package rule

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"mvdan.cc/sh/v3/syntax"

	"github.com/perplexityai/numbat/internal/model"
)

const (
	shellCommandsVariable    = "shell_commands"
	shellParseFailedVariable = "shell_parse_failed"
	maxShellCommandBytes     = 256 << 10
	maxShellCommands         = 64
	maxShellListItems        = 512
	maxCommandExpansionDepth = 4
)

type commandDialect uint8

const (
	dialectAuto commandDialect = iota
	dialectPOSIX
	dialectPowerShell
	dialectCMD
)

type sequenceActivations struct {
	detection            map[string]any
	remote               []map[string]any
	shellUsable          bool
	shellEnforcementSafe bool
	err                  error
}

// prepareActivations adds the rule-only shell command projection when a
// compiled expression references it. Detection sees every statically proven
// command. The projection is never emitted.
func prepareActivations(adapter types.Adapter, ev model.Event, needShellCommands bool) sequenceActivations {
	detection := ev.CELActivation()
	view := detection["event"].(map[string]any)
	// CEL propagates these only if the expression needs the payload. A rule
	// scoped to a different event remains evaluable, and metadata-only rules
	// can explicitly detect incomplete capture.
	if ev.ToolInputTruncatedForAnalysis() || ev.ToolInputForAnalysis() == "" && ev.ToolInputBytesForAnalysis() > 0 {
		view["tool_input"] = types.NewErr("tool input is incomplete")
	}
	if ev.ToolResultTruncatedForAnalysis() || ev.ToolResultForAnalysis() == "" && ev.ToolResultBytesForAnalysis() > 0 {
		view["tool_result"] = types.NewErr("tool result is incomplete")
	}
	for _, field := range ev.ContentOmitted {
		switch field {
		case "content", "tool_input", "tool_result":
			view[field] = types.NewErr("%s was omitted from record output", field)
		}
	}

	detection["event"] = adapter.NativeToValue(detection["event"])
	if !needShellCommands {
		return sequenceActivations{
			detection:            detection,
			shellUsable:          true,
			shellEnforcementSafe: true,
		}
	}
	analysis := analyzeEventShellCommandsDetailed(ev)
	detection[shellCommandsVariable] = shellCommandList(adapter, analysis.commands)
	detection[shellParseFailedVariable] = !analysis.usable
	var remote []map[string]any
	for commands := range slices.Values(analysis.remote) {
		activation := maps.Clone(detection)
		activation[shellCommandsVariable] = shellCommandList(adapter, commands)
		remote = append(remote, activation)
	}
	if analysis.err != nil {
		analysis.err = &shellAnalysisError{err: analysis.err, unusable: !analysis.usable}
	}
	return sequenceActivations{
		detection:            detection,
		remote:               remote,
		shellUsable:          analysis.usable,
		shellEnforcementSafe: analysis.enforcementSafe,
		err:                  analysis.err,
	}
}

// commandSafeForEnforcement rejects a command whose runtime meaning can differ
// from the parsed argv used by a rule.
func commandSafeForEnforcement(command ShellCommand) bool {
	if command.Preview != previewNormal || command.FunctionCall || command.enforcementUnsafe {
		return false
	}
	for _, argument := range command.Arguments {
		if argument.Expands {
			return false
		}
	}
	for _, assignment := range command.Assignments {
		if assignment.runtimeDependent {
			return false
		}
	}
	for _, redirect := range command.Redirects {
		if redirect.TargetExpands {
			return false
		}
	}
	return true
}

func shellCommandList(adapter types.Adapter, commands []ShellCommand) ref.Val {
	values := make([]ref.Val, len(commands))
	for i := range commands {
		values[i] = adapter.NativeToValue(commands[i])
	}
	return types.NewRefValList(adapter, values)
}

// SequenceActivations contains the CEL activation and command-analysis status
// shared by every sequence step for one event.
type SequenceActivations struct {
	Detection            map[string]any
	ShellUsable          bool
	ShellEnforcementSafe bool
	Err                  error
}

// PrepareSequenceActivations builds the command view shared by every sequence
// step for an event.
func PrepareSequenceActivations(ev model.Event, rules []*SequenceRule) SequenceActivations {
	var adapter types.Adapter = types.DefaultTypeAdapter
	if len(rules) > 0 {
		adapter = rules[0].adapter
	}
	for _, r := range rules {
		if r.usesShellCommands {
			prepared := prepareActivations(adapter, ev, true)
			return SequenceActivations{
				Detection:            prepared.detection,
				ShellUsable:          prepared.shellUsable,
				ShellEnforcementSafe: prepared.shellEnforcementSafe,
				Err:                  prepared.err,
			}
		}
	}
	prepared := prepareActivations(adapter, ev, false)
	return SequenceActivations{
		Detection:            prepared.detection,
		ShellUsable:          prepared.shellUsable,
		ShellEnforcementSafe: prepared.shellEnforcementSafe,
		Err:                  prepared.err,
	}
}

type fatalShellAnalysisError struct {
	err error
}

func (e *fatalShellAnalysisError) Error() string { return e.err.Error() }
func (e *fatalShellAnalysisError) Unwrap() error { return e.err }

func hasFatalShellAnalysisError(err error) bool {
	var fatal *fatalShellAnalysisError
	return errors.As(err, &fatal)
}

type shellAnalysisError struct {
	err      error
	unusable bool
}

func (e *shellAnalysisError) Error() string   { return e.err.Error() }
func (e *shellAnalysisError) Unwrap() []error { return []error{e.err} }

// IsShellAnalysisUnusable reports whether err holds nothing but the diagnostic
// for a command with no usable projection.
func IsShellAnalysisUnusable(err error) bool { return isShellAnalysisError(err, true) }

func IsShellAnalysisError(err error) bool { return isShellAnalysisError(err, false) }

func isShellAnalysisError(err error, unusable bool) bool {
	if analysis, ok := err.(*shellAnalysisError); ok {
		return analysis.unusable || !unusable
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return false
	}
	children := joined.Unwrap()
	for _, child := range children {
		if !isShellAnalysisError(child, unusable) {
			return false
		}
	}
	return len(children) > 0
}

type shellAnalyzer struct {
	commands                  []ShellCommand
	issues                    []error
	issueIndex                map[string]int
	powerShellFunctions       map[string]string
	activePowerShellFunctions map[string]bool
	powerShellWhatIf          powerShellWhatIfState
	remote                    []func()
	enforcementUnsafe         bool
	previousStatements        map[*syntax.Stmt]*syntax.Stmt
	resolveNames              bool
	scriptAssignments         map[string]*scriptAssignment
	statementCounter          int64
	pipelineCounter           int64
	halt                      bool
}

type shellAnalysis struct {
	commands        []ShellCommand
	remote          [][]ShellCommand
	usable          bool
	enforcementSafe bool
	err             error
}

func analyzeShellCommands(source string) ([]ShellCommand, bool, error) {
	return analyzeShellCommandsAs(source, dialectAuto)
}

func analyzeEventShellCommands(ev model.Event) ([]ShellCommand, bool, error) {
	analysis := analyzeEventShellCommandsDetailed(ev)
	return analysis.commands, analysis.usable, analysis.err
}

func analyzeEventShellCommandsDetailed(ev model.Event) shellAnalysis {
	return analyzeShellCommandsDetailed(ev.Command, commandDialectHint(ev.ToolName))
}

func analyzeShellCommandsAs(source string, dialect commandDialect) ([]ShellCommand, bool, error) {
	analysis := analyzeShellCommandsDetailed(source, dialect)
	return analysis.commands, analysis.usable, analysis.err
}

func analyzeShellCommandsDetailed(source string, dialect commandDialect) shellAnalysis {
	if strings.TrimSpace(source) == "" {
		return shellAnalysis{usable: true, enforcementSafe: true}
	}
	a := shellAnalyzer{}
	a.parseDialect(source, dialect, 0, nil)
	err := errors.Join(a.issues...)
	enforcementSafe := !a.enforcementUnsafe && len(a.commands) > 0
	if enforcementSafe {
		for i := range a.commands {
			if !commandSafeForEnforcement(a.commands[i]) {
				enforcementSafe = false
				break
			}
		}
	}
	analysis := shellAnalysis{
		commands:        a.commands,
		usable:          err == nil || len(a.commands) > 0,
		enforcementSafe: enforcementSafe,
		err:             err,
	}
	for i := 0; i < len(a.remote); i++ {
		n := len(a.commands)
		a.remote[i]()
		if len(a.commands) > n {
			analysis.remote = append(analysis.remote, a.commands[n:])
		}
	}
	return analysis
}

func commandDialectHint(toolName string) commandDialect {
	switch commandProgram(strings.TrimSpace(toolName)) {
	case "bash", "sh", "zsh", "dash", "ksh", "mksh":
		return dialectPOSIX
	case "powershell", "pwsh":
		return dialectPowerShell
	case "cmd":
		return dialectCMD
	default:
		return dialectAuto
	}
}

func (a *shellAnalyzer) parseDialect(source string, dialect commandDialect, depth int, wrappers []ShellWrapper) {
	if a.halt {
		return
	}
	switch {
	case len(source) > maxShellCommandBytes:
		a.reportFatal(fmt.Errorf("shell command analysis: input exceeds %d bytes", maxShellCommandBytes))
		return
	case depth > maxCommandExpansionDepth:
		a.report(fmt.Errorf("shell command analysis: expansion nesting exceeds %d", maxCommandExpansionDepth))
		return
	}

	if dialect == dialectAuto {
		dialect = explicitSyntaxDialect(source)
		if dialect == dialectAuto {
			dialect = inferCommandDialect(source)
		}
	}
	switch dialect {
	case dialectPowerShell:
		if !powerShellEnforcementShapeSafe(source) {
			a.enforcementUnsafe = true
		}
		a.parsePowerShell(source, depth, wrappers)
		return
	case dialectCMD:
		if !cmdEnforcementShapeSafe(source) {
			a.enforcementUnsafe = true
		}
		a.parseCMD(source, depth, wrappers)
		return
	case dialectPOSIX:
	default:
		a.reportFatal(errors.New("shell command analysis: unsupported command dialect"))
		return
	}

	file, err := parseShell(source)
	if err != nil {
		a.reportFatal(errors.New("shell command analysis: unsupported or malformed syntax"))
		return
	}
	if !posixEnforcementShapeSafe(file) {
		a.enforcementUnsafe = true
	}
	outerPrevious, outerResolve, outerAssignments := a.previousStatements, a.resolveNames, a.scriptAssignments
	a.previousStatements = previousStatements(file)
	a.scriptAssignments = scriptNames(file)
	resolvable, inferable := a.staticNamesResolvable(source, file)
	a.resolveNames = resolvable
	if !inferable {
		a.scriptAssignments = nil
	}
	a.walk(source, file, depth, make(map[string]*syntax.Stmt), make(map[string]bool), wrappers)
	a.previousStatements, a.resolveNames, a.scriptAssignments = outerPrevious, outerResolve, outerAssignments
}

func previousStatements(root syntax.Node) map[*syntax.Stmt]*syntax.Stmt {
	previous := make(map[*syntax.Stmt]*syntax.Stmt)
	record := func(stmts []*syntax.Stmt) {
		for i := 1; i < len(stmts); i++ {
			previous[stmts[i]] = stmts[i-1]
		}
	}
	syntax.Walk(root, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.File:
			record(node.Stmts)
		case *syntax.Block:
			record(node.Stmts)
		case *syntax.Subshell:
			record(node.Stmts)
		case *syntax.IfClause:
			record(node.Cond)
			record(node.Then)
		case *syntax.WhileClause:
			record(node.Cond)
			record(node.Do)
		case *syntax.ForClause:
			record(node.Do)
		case *syntax.CaseItem:
			record(node.Stmts)
		}
		return true
	})
	return previous
}

func (a *shellAnalyzer) staticNamesResolvable(source string, root syntax.Node) (bool, bool) {
	if strings.Contains(source, "IFS") {
		return false, false
	}
	resolvable, inferable, inferred := true, true, false
	syntax.Walk(root, func(node syntax.Node) bool {
		if !resolvable {
			return false
		}
		switch node := node.(type) {
		case *syntax.DeclClause, *syntax.ArithmCmd, *syntax.ArithmExp, *syntax.LetClause, *syntax.CStyleLoop, *syntax.CoprocClause:
			resolvable = false
		case *syntax.TestClause:
			inferable = false
		case *syntax.Redirect:
			if node.N != nil && strings.HasPrefix(node.N.Value, "{") {
				resolvable = false
			}
		case *syntax.ParamExp:
			if node.Exp != nil && (node.Exp.Op == syntax.AssignUnset || node.Exp.Op == syntax.AssignUnsetOrNull) {
				resolvable = false
			}
		case *syntax.Stmt:
			call, ok := node.Cmd.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			args := call.Args
			if resolved, scriptWide := a.resolveExecutable(node, args[0]); resolved != nil {
				args = append(resolved, args[1:]...)
				inferred = inferred || scriptWide
			}
			for len(args) > 0 {
				name, ok := commandName(args)
				if !ok {
					resolvable = false
					return false
				}
				switch commandProgram(name) {
				case "command", "builtin", "exec", "-":
					args = args[1:]
					for len(args) > 0 {
						if value, ok := staticWord(args[0]); !ok || !strings.HasPrefix(value, "-") {
							break
						}
						args = args[1:]
					}
					continue
				case "trap", "eval", "source", ".", "unset", "readonly", "declare", "typeset", "local", "nameref",
					"export", "set", "shopt", "enable", "alias", "emulate", "setopt", "print":
					resolvable = false
				case "read", "readarray", "mapfile", "getopts", "wait", "compgen", "printf", "test", "[":
					// Builtins can write through expanded names, printf formats,
					// or arithmetic test operands; do not infer their targets.
					inferable = false
				}
				return true
			}
		}
		return true
	})
	return resolvable && (inferable || !inferred), inferable
}

func (a *shellAnalyzer) resolveExecutable(stmt *syntax.Stmt, word *syntax.Word) ([]*syntax.Word, bool) {
	name, quoted, ok := executableParameter(word)
	if !ok {
		return nil, false
	}
	if value, ok := literalAssignment(a.previousStatements[stmt], name); ok && !strings.ContainsAny(value, " \t\n*?[{~=") {
		return []*syntax.Word{resolvedExecutableWord(word, quoted, value)}, false
	}
	assigned := a.scriptAssignments[name]
	if implicitlyWrittenNames[name] || assigned == nil || assigned.writes != 1 || assigned.stmt == nil || assigned.stmt.End().Offset() > stmt.Pos().Offset() {
		return nil, false
	}
	value, ok := literalAssignment(assigned.stmt, name)
	if !ok || strings.ContainsAny(value, "*?[]{}~\\'\"$`;&|<>()#!") || strings.IndexFunc(value, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) >= 0 {
		return nil, false
	}
	fields := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' })
	if len(fields) == 0 || len(fields) > maxShellListItems || strings.Contains(fields[0], "=") || quoted != nil && (len(fields) != 1 || fields[0] != value) {
		return nil, false
	}
	words := make([]*syntax.Word, len(fields))
	for i, field := range fields {
		words[i] = resolvedExecutableWord(word, quoted, field)
	}
	return words, true
}

func executableParameter(word *syntax.Word) (string, *syntax.DblQuoted, bool) {
	if word == nil || len(word.Parts) != 1 {
		return "", nil, false
	}
	part := word.Parts[0]
	quoted, dblQuoted := part.(*syntax.DblQuoted)
	if dblQuoted {
		if len(quoted.Parts) != 1 {
			return "", nil, false
		}
		part = quoted.Parts[0]
	}
	param, ok := part.(*syntax.ParamExp)
	if !ok || param.Param == nil || shellManagedNames[param.Param.Value] || param.Excl || param.Length || param.Width || param.IsSet || param.Flags != nil ||
		param.Split != syntax.OptUnset || param.GlobSubst != syntax.OptUnset || param.RcExpand != syntax.OptUnset ||
		param.NestedParam != nil || param.Index != nil || param.Slice != nil || param.Repl != nil ||
		len(param.Modifiers) != 0 || param.Names != 0 || param.Exp != nil {
		return "", nil, false
	}
	return param.Param.Value, quoted, true
}

func literalAssignment(stmt *syntax.Stmt, name string) (string, bool) {
	if stmt == nil || stmt.Background || stmt.Coprocess || stmt.Negated || len(stmt.Redirs) != 0 {
		return "", false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 0 || len(call.Assigns) != 1 {
		return "", false
	}
	assignment := call.Assigns[0]
	if assignment.Name == nil || assignment.Name.Value != name || assignment.Naked || assignment.Append ||
		assignment.Index != nil || assignment.Array != nil || assignment.Value == nil {
		return "", false
	}
	for _, valuePart := range assignment.Value.Parts {
		switch valuePart := valuePart.(type) {
		case *syntax.Lit:
			if strings.ContainsRune(valuePart.Value, '\\') {
				return "", false
			}
		case *syntax.SglQuoted:
			if valuePart.Dollar {
				return "", false
			}
		case *syntax.DblQuoted:
			if valuePart.Dollar {
				return "", false
			}
		}
	}
	value, ok := staticWord(assignment.Value)
	if !ok || value == "" {
		return "", false
	}
	return value, true
}

func resolvedExecutableWord(word *syntax.Word, quoted *syntax.DblQuoted, value string) *syntax.Word {
	var resolved syntax.WordPart = &syntax.Lit{ValuePos: word.Pos(), ValueEnd: word.End(), Value: value}
	if quoted != nil {
		resolved = &syntax.DblQuoted{Left: quoted.Left, Right: quoted.Right, Parts: []syntax.WordPart{resolved}}
	}
	return &syntax.Word{Parts: []syntax.WordPart{resolved}}
}

type scriptAssignment struct {
	stmt   *syntax.Stmt
	writes int
}

func scriptNames(file *syntax.File) map[string]*scriptAssignment {
	top := make(map[*syntax.Stmt]bool, len(file.Stmts))
	for _, stmt := range file.Stmts {
		top[stmt] = true
	}
	assignments := make(map[string]*scriptAssignment)
	write := func(name string, stmt *syntax.Stmt) {
		entry := assignments[name]
		if entry == nil {
			entry = &scriptAssignment{}
			assignments[name] = entry
		}
		entry.writes++
		if top[stmt] {
			entry.stmt = stmt
		}
	}
	var current *syntax.Stmt
	arithmetic := false
	statements := 0
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.BinaryArithm, *syntax.UnaryArithm:
			arithmetic = true
		case *syntax.Stmt:
			current = node
			statements++
		case *syntax.Assign:
			if node.Name != nil {
				write(node.Name.Value, current)
			}
		case *syntax.WordIter:
			if node.Name != nil {
				write(node.Name.Value, nil)
			}
		}
		return true
	})
	if arithmetic || statements > maxShellCommands {
		return nil
	}
	return assignments
}

var implicitlyWrittenNames = map[string]bool{
	"REPLY": true, "OPTARG": true, "OPTERR": true, "PWD": true, "OLDPWD": true, "MAPFILE": true, "BASH_REMATCH": true,
	"COPROC": true, "COLUMNS": true, "LINES": true, "READLINE_LINE": true, "READLINE_POINT": true, "READLINE_MARK": true,
	"BASH_ARGV0": true, "BASH_XTRACEFD": true, "HISTFILE": true,
}

var shellManagedNames = map[string]bool{
	"_": true, "RANDOM": true, "SRANDOM": true, "SECONDS": true, "LINENO": true,
	"EPOCHSECONDS": true, "EPOCHREALTIME": true, "BASH_MONOSECONDS": true, "HISTCMD": true, "BASHPID": true,
	"OPTIND": true, "BASH_SUBSHELL": true,
	"BASH_COMMAND": true, "FUNCNAME": true, "BASH_SOURCE": true, "BASH_LINENO": true,
	"BASH_ARGV": true, "BASH_ARGC": true, "GROUPS": true, "DIRSTACK": true, "PIPESTATUS": true,
	"UID": true, "EUID": true, "PPID": true, "SHELLOPTS": true, "BASHOPTS": true, "BASH_VERSINFO": true,
}

func (a *shellAnalyzer) walk(source string, root syntax.Node, depth int, functions map[string]*syntax.Stmt, activeFunctions map[string]bool, wrappers []ShellWrapper) {
	relations := a.buildPOSIXRelations(root)
	syntax.Walk(root, func(node syntax.Node) bool {
		if a.halt {
			return false
		}
		switch node := node.(type) {
		case *syntax.FuncDecl:
			if node.Name != nil {
				functions[node.Name.Value] = node.Body
			}
			for _, name := range node.Names {
				functions[name.Value] = node.Body
			}
			return false
		case *syntax.Stmt:
			ctx := relations.context(node)
			if declaration, ok := node.Cmd.(*syntax.DeclClause); ok {
				command, add, err := projectPOSIXDeclaration(source, declaration, node.Redirs, wrappers, ctx)
				if err != nil {
					a.report(err)
					return true
				}
				if add {
					return a.add(command)
				}
				return true
			}
			call, ok := node.Cmd.(*syntax.CallExpr)
			if !ok {
				if node.Cmd == nil && len(node.Redirs) > 0 {
					command, add, err := projectPOSIXCommand(source, nil, nil, node.Redirs, wrappers, ctx)
					if err != nil {
						a.report(err)
						return true
					}
					if add {
						return a.add(command)
					}
				}
				return true
			}
			callArgs := call.Args
			inferred := false
			if a.resolveNames && len(callArgs) > 0 {
				var resolved []*syntax.Word
				if resolved, inferred = a.resolveExecutable(node, callArgs[0]); resolved != nil {
					callArgs = append(resolved, callArgs[1:]...)
				}
			}
			command, add, err := projectPOSIXCommand(source, callArgs, call.Assigns, node.Redirs, wrappers, ctx)
			if err != nil {
				a.report(err)
				return true
			}
			command.enforcementUnsafe = inferred
			if name, ok := commandName(callArgs); ok && functions[name] != nil {
				command.FunctionCall = true
				command.Recursive = activeFunctions[name]
			}
			if add && !a.add(command) {
				return false
			}

			args := callArgs
			commandWrappers := cloneWrappers(wrappers)
			allowShellBuiltins := !command.FunctionCall
			for !command.FunctionCall {
				wrapperName, _ := commandName(args)
				inner, enforcementSafe := unwrapCommand(args)
				if inner == nil {
					break
				}
				if !enforcementSafe {
					a.enforcementUnsafe = true
				}
				wrapperProgram := commandProgram(wrapperName)
				if !allowShellBuiltins && (wrapperProgram == "command" || wrapperProgram == "exec") {
					a.enforcementUnsafe = true
				}
				// Basename projection aids detection but cannot prove that a
				// path-qualified program implements the wrapper's semantics.
				if wrapperName != commandProgram(wrapperName) {
					a.enforcementUnsafe = true
				}
				wrapper, err := wrapperProjection(source, args, inner)
				if err != nil {
					a.report(err)
					break
				}
				if wrapperProgram == "command" {
					childName, _ := commandName(inner)
					switch commandProgram(childName) {
					case "command", "exec":
						a.enforcementUnsafe = true
					}
				}
				commandWrappers = append(commandWrappers, wrapper)
				args = inner
				allowShellBuiltins = allowShellBuiltins && wrapperProgram == "command"
				innerCommand, add, err := projectPOSIXCommand(source, args, call.Assigns, node.Redirs, commandWrappers, ctx)
				if err != nil {
					a.report(err)
					break
				}
				innerCommand.enforcementUnsafe = inferred
				if add && !a.add(innerCommand) {
					return false
				}
			}

			if !command.FunctionCall {
				if script, dialect, wrapper, ok, err := wrapperScript(source, args); err != nil {
					a.report(err)
				} else if ok {
					a.enforcementUnsafe = true
					innerWrappers := append(cloneWrappers(commandWrappers), wrapper)
					a.parseDialect(script, dialect, depth+1, innerWrappers)
				}
				if script, ok := interpreterHeredoc(args, node.Redirs); ok {
					wrapper, err := projectInterpreterWrapper(source, args)
					if err != nil {
						a.report(err)
					} else {
						innerWrappers := append(cloneWrappers(commandWrappers), wrapper)
						a.parseDialect(script, dialectPOSIX, depth+1, innerWrappers)
					}
				}
				if script, wrapper, ok := sshScript(source, args); ok {
					innerWrappers := append(cloneWrappers(commandWrappers), wrapper)
					a.remote = append(a.remote, func() { a.parseDialect(script, dialectPOSIX, depth+1, innerWrappers) })
				}
			}
			if allowShellBuiltins {
				if script, ok := evalScript(source, args); ok {
					a.enforcementUnsafe = true
					a.parseDialect(script, dialectPOSIX, depth+1, commandWrappers)
				}
			}
			if command.FunctionCall {
				if name, ok := commandName(callArgs); ok {
					if body := functions[name]; body != nil && depth < maxCommandExpansionDepth && !activeFunctions[name] {
						activeFunctions[name] = true
						a.walk(source, body, depth+1, functions, activeFunctions, commandWrappers)
						delete(activeFunctions, name)
					}
				}
			}
		}
		return true
	})
}

func (a *shellAnalyzer) add(command ShellCommand) bool {
	if len(a.commands) == maxShellCommands {
		a.report(fmt.Errorf("shell command analysis: command count exceeds %d", maxShellCommands))
		a.halt = true
		return false
	}
	if limitShellCommandLists(&command) {
		command.Preview = previewUncertain
		a.report(fmt.Errorf("shell command analysis: command projection list exceeds %d items", maxShellListItems))
	}
	a.commands = append(a.commands, command)
	return true
}

func limitShellCommandLists(command *ShellCommand) bool {
	limited := limitSlice(&command.Argv)
	if limitSlice(&command.Arguments) {
		limited = true
	}
	for i := range command.Arguments {
		limited = limitSlice(&command.Arguments[i].Subcommands) || limited
	}
	if limitSlice(&command.Assignments) {
		limited = true
	}
	if limitSlice(&command.Redirects) {
		limited = true
	}
	for i := range command.Redirects {
		limited = limitSlice(&command.Redirects[i].Subcommands) || limited
	}
	for i := range command.Wrappers {
		limited = limitSlice(&command.Wrappers[i].Argv) || limited
	}
	return limited
}

func limitSlice[T any](values *[]T) bool {
	if len(*values) <= maxShellListItems {
		return false
	}
	*values = (*values)[:maxShellListItems:maxShellListItems]
	return true
}

func (a *shellAnalyzer) report(err error) {
	a.addIssue(err, false)
}

func (a *shellAnalyzer) reportFatal(err error) {
	a.addIssue(err, true)
}

func (a *shellAnalyzer) addIssue(err error, fatal bool) {
	if err == nil {
		return
	}
	a.enforcementUnsafe = true
	if a.issueIndex == nil {
		a.issueIndex = make(map[string]int)
	}
	key := err.Error()
	if index, ok := a.issueIndex[key]; ok {
		if fatal && !hasFatalShellAnalysisError(a.issues[index]) {
			a.issues[index] = &fatalShellAnalysisError{err: err}
		}
		return
	}
	if fatal {
		err = &fatalShellAnalysisError{err: err}
	}
	a.issueIndex[key] = len(a.issues)
	a.issues = append(a.issues, err)
}

func (a *shellAnalyzer) nextStatement() int64 {
	a.statementCounter++
	return a.statementCounter
}

func (a *shellAnalyzer) nextPipeline() int64 {
	a.pipelineCounter++
	return a.pipelineCounter
}

func parseShell(source string) (*syntax.File, error) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(source), "")
	if err == nil {
		return file, nil
	}
	return syntax.NewParser(syntax.Variant(syntax.LangZsh)).Parse(strings.NewReader(source), "")
}

func sourceSpan(source string, start, end syntax.Pos) (string, error) {
	startOffset, endOffset := start.Offset(), end.Offset()
	if startOffset > endOffset || endOffset > uint(len(source)) {
		return "", errors.New("shell command analysis: invalid parser span")
	}
	return strings.TrimSpace(source[startOffset:endOffset]), nil
}

type commandWrapperSpec struct {
	valueOptions               map[string]bool
	optionalValueOptions       map[string]bool
	flagOptions                map[string]bool
	stopOptions                map[string]bool
	detectionOnlyOptions       map[string]bool
	assignments                bool
	assignmentsAfterTerminator bool
	optionsAfterAssignments    bool
}

var (
	sudoWrapper = commandWrapperSpec{
		valueOptions:            stringSet("-C", "-D", "-g", "-h", "-p", "-R", "-r", "-T", "-t", "-u", "--chdir", "--close-from", "--group", "--host", "--prompt", "--role", "--type", "--user"),
		optionalValueOptions:    stringSet("--preserve-env"),
		flagOptions:             stringSet("-B", "-b", "-E", "-H", "-n", "-P", "--background", "--bell", "--set-home", "--non-interactive"),
		stopOptions:             stringSet("-e", "-K", "-L", "-l", "-U", "-V", "-v", "--edit", "--help", "--list", "--other-user", "--remove-timestamp", "--validate", "--version"),
		detectionOnlyOptions:    stringSet("-A", "-i", "-k", "-N", "-S", "-s", "--askpass", "--login", "--no-update", "--reset-timestamp", "--shell", "--stdin"),
		assignments:             true,
		optionsAfterAssignments: true,
	}
	doasWrapper = commandWrapperSpec{
		valueOptions: stringSet("-a", "-u"),
		flagOptions:  stringSet("-n"),
		stopOptions:  stringSet("-C", "-L", "-s"),
	}
	envWrapper = commandWrapperSpec{
		valueOptions:               stringSet("-C", "-u", "--chdir", "--unset"),
		flagOptions:                stringSet("-", "-0", "-i", "--ignore-environment", "--null"),
		stopOptions:                stringSet("-S", "--help", "--split-string", "--version"),
		assignments:                true,
		assignmentsAfterTerminator: true,
	}
	execWrapper = commandWrapperSpec{
		valueOptions: stringSet("-a"),
		flagOptions:  stringSet("-c", "-l"),
	}
	sshWrapper = commandWrapperSpec{
		valueOptions: stringSet("-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-o", "-P", "-p", "-R", "-S", "-w"),
		flagOptions:  stringSet("-4", "-6", "-A", "-a", "-C", "-f", "-g", "-K", "-k", "-M", "-n", "-q", "-T", "-t", "-v", "-X", "-x", "-Y", "-y"),
	}
)

func stringSet(values ...string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

func unwrapCommand(args []*syntax.Word) ([]*syntax.Word, bool) {
	name, ok := commandName(args)
	if !ok {
		return nil, false
	}
	switch commandProgram(name) {
	case "sudo":
		return commandAfterWrapper(args, sudoWrapper)
	case "doas":
		return commandAfterWrapper(args, doasWrapper)
	case "env":
		return commandAfterWrapper(args, envWrapper)
	case "exec":
		return commandAfterWrapper(args, execWrapper)
	case "command":
		inner, ok := commandAfterCommandBuiltin(args)
		if !ok {
			return nil, false
		}
		return inner, true
	case "nohup":
		if len(args) > 1 {
			value, static := staticWord(args[1])
			if static && value == "--" {
				args = args[1:]
			}
		}
		if len(args) > 1 {
			value, static := staticWord(args[1])
			if !static || strings.HasPrefix(value, "-") {
				return nil, false
			}
			return args[1:], true
		}
	}
	return nil, false
}

func commandAfterWrapper(args []*syntax.Word, spec commandWrapperSpec) ([]*syntax.Word, bool) {
	enforcementSafe := true
	for i := 1; i < len(args); i++ {
		value, ok := staticWord(args[i])
		if !ok {
			return nil, false
		}
		if value == "--" {
			i++
			if spec.assignmentsAfterTerminator {
				for i < len(args) {
					value, ok = staticWord(args[i])
					if !ok {
						return nil, false
					}
					if !isAssignment(value) {
						break
					}
					i++
				}
			}
			if i < len(args) {
				return args[i:], enforcementSafe
			}
			return nil, false
		}
		if spec.assignments && isAssignment(value) {
			if spec.optionsAfterAssignments {
				continue
			}
			for i++; i < len(args); i++ {
				value, ok = staticWord(args[i])
				if !ok {
					return nil, false
				}
				if !isAssignment(value) {
					return args[i:], enforcementSafe
				}
			}
			return nil, false
		}
		if value == "-" {
			if spec.flagOptions[value] {
				continue
			}
			return args[i:], enforcementSafe
		}
		if !strings.HasPrefix(value, "-") {
			return args[i:], enforcementSafe
		}

		if strings.HasPrefix(value, "--") {
			option, attached := splitLongOption(value)
			switch {
			case spec.stopOptions[option]:
				return nil, false
			case spec.valueOptions[option]:
				enforcementSafe = false
				if attached {
					continue
				}
				i++
				if i >= len(args) {
					return nil, false
				}
			case spec.optionalValueOptions[option]:
				if attached {
					enforcementSafe = false
				}
			case spec.flagOptions[option]:
				if attached {
					return nil, false
				}
			case spec.detectionOnlyOptions[option]:
				if attached {
					return nil, false
				}
				enforcementSafe = false
			default:
				return nil, false
			}
			continue
		}
		consumeNext, safe, ok := consumeShortOptions(value, spec)
		if !ok {
			return nil, false
		}
		enforcementSafe = enforcementSafe && safe
		if consumeNext {
			i++
			if i >= len(args) {
				return nil, false
			}
		}
	}
	return nil, false
}

func splitLongOption(value string) (string, bool) {
	if i := strings.IndexByte(value, '='); i >= 0 {
		return value[:i], true
	}
	return value, false
}

func consumeShortOptions(value string, spec commandWrapperSpec) (bool, bool, bool) {
	if len(value) < 2 || value[0] != '-' {
		return false, false, false
	}
	enforcementSafe := true
	for i := 1; i < len(value); i++ {
		option := "-" + value[i:i+1]
		switch {
		case spec.stopOptions[option]:
			return false, false, false
		case spec.valueOptions[option]:
			return i+1 == len(value), false, true
		case spec.flagOptions[option]:
			continue
		case spec.detectionOnlyOptions[option]:
			enforcementSafe = false
		default:
			return false, false, false
		}
	}
	return false, enforcementSafe, true
}

func commandAfterCommandBuiltin(args []*syntax.Word) ([]*syntax.Word, bool) {
	for i := 1; i < len(args); i++ {
		value, ok := staticWord(args[i])
		if !ok {
			return nil, false
		}
		switch value {
		case "--":
			if i+1 < len(args) {
				return args[i+1:], true
			}
			return nil, false
		case "-p":
			continue
		case "-v", "-V":
			return nil, false
		default:
			if strings.HasPrefix(value, "-") {
				return nil, false
			}
			return args[i:], true
		}
	}
	return nil, false
}

func isAssignment(value string) bool {
	i := strings.IndexByte(value, '=')
	if i <= 0 {
		return false
	}
	for j, r := range value[:i] {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		digit := r >= '0' && r <= '9'
		if r != '_' && !letter && (j == 0 || !digit) {
			return false
		}
	}
	return true
}

func wrapperScript(source string, args []*syntax.Word) (string, commandDialect, ShellWrapper, bool, error) {
	if len(args) == 0 {
		return "", dialectAuto, ShellWrapper{}, false, nil
	}
	name, ok := staticWord(args[0])
	if !ok {
		return "", dialectAuto, ShellWrapper{}, false, errors.New("shell command analysis: dynamic interpreter invocation")
	}
	switch commandProgram(name) {
	case "sh", "bash", "dash", "zsh", "ksh", "mksh":
		for i := 1; i+1 < len(args); i++ {
			flag, ok := staticWord(args[i])
			if !ok {
				return "", dialectAuto, ShellWrapper{}, false, errors.New("shell command analysis: dynamic interpreter option")
			}
			if flag == "--" || flag == "-" || !strings.HasPrefix(flag, "-") {
				return "", dialectAuto, ShellWrapper{}, false, nil
			}
			if flag == "-o" || flag == "-O" || flag == "--rcfile" || flag == "--init-file" {
				i++
				continue
			}
			if !isShellCommandFlag(flag) {
				continue
			}
			script, ok := scriptWord(source, args[i+1])
			if !ok {
				return "", dialectAuto, ShellWrapper{}, false, errors.New("shell command analysis: dynamic inline shell command")
			}
			wrapper, err := projectInterpreterWrapper(source, args[:i+1])
			return script, dialectPOSIX, wrapper, err == nil, err
		}
	case "pwsh", "powershell":
		script, prefix, ok, err := powerShellWrapperScript(source, args)
		if err != nil || !ok {
			return "", dialectAuto, ShellWrapper{}, false, err
		}
		wrapper, err := projectInterpreterWrapper(source, args[:prefix])
		return script, dialectPowerShell, wrapper, err == nil, err
	case "cmd":
		script, prefix, ok, err := cmdWrapperScript(source, args)
		if err != nil || !ok {
			return "", dialectAuto, ShellWrapper{}, false, err
		}
		wrapper, err := projectInterpreterWrapper(source, args[:prefix])
		return script, dialectCMD, wrapper, err == nil, err
	}
	return "", dialectAuto, ShellWrapper{}, false, nil
}

func (a *shellAnalyzer) expandProjectedInterpreter(command ShellCommand, depth int) {
	script, dialect, prefix, ok, err := projectedInterpreterScript(command)
	if err != nil {
		a.report(err)
		return
	}
	if !ok {
		return
	}
	a.enforcementUnsafe = true
	wrapper := ShellWrapper{
		Executable: command.Executable,
		Name:       command.Name,
		Argv:       append([]string(nil), command.Argv[:prefix]...),
	}
	wrappers := append(cloneWrappers(command.Wrappers), wrapper)
	a.parseDialect(script, dialect, depth+1, wrappers)
}

func projectedInterpreterScript(command ShellCommand) (string, commandDialect, int, bool, error) {
	args := command.Arguments
	if len(args) == 0 {
		return "", dialectAuto, 0, false, nil
	}
	switch command.Name {
	case "sh", "bash", "dash", "zsh", "ksh", "mksh":
		for i := 1; i+1 < len(args); i++ {
			flag := args[i]
			if flag.Expands {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic interpreter option")
			}
			if flag.Value == "--" || flag.Value == "-" || !strings.HasPrefix(flag.Value, "-") {
				return "", dialectAuto, 0, false, nil
			}
			if flag.Value == "-o" || flag.Value == "-O" || flag.Value == "--rcfile" || flag.Value == "--init-file" {
				i++
				continue
			}
			if !isShellCommandFlag(flag.Value) {
				continue
			}
			script, ok := joinProjectedScript(args[i+1:])
			if !ok {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic inline shell command")
			}
			return script, dialectPOSIX, i + 1, true, nil
		}
	case "pwsh", "powershell":
		return projectedPowerShellScript(args)
	case "cmd":
		return projectedCMDScript(args)
	}
	return "", dialectAuto, 0, false, nil
}

func projectedPowerShellScript(args []ShellArgument) (string, commandDialect, int, bool, error) {
	for i := 1; i < len(args); i++ {
		if args[i].Expands {
			return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic PowerShell option")
		}
		flag := args[i].Value
		switch powerShellOption(flag) {
		case "-command":
			if i+1 >= len(args) {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: PowerShell command option without value")
			}
			script, ok := joinProjectedScript(args[i+1:])
			if !ok || script == "-" {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic PowerShell command input")
			}
			return script, dialectPowerShell, i + 1, true, nil
		case "-commandwithargs":
			if i+1 >= len(args) {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: PowerShell command option without value")
			}
			script, ok := joinProjectedScript(args[i+1 : i+2])
			if !ok || script == "-" {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic PowerShell command input")
			}
			return script, dialectPowerShell, i + 1, true, nil
		case "-encodedcommand":
			if i+1 >= len(args) || args[i+1].Expands {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: invalid PowerShell encoded command")
			}
			script, ok := decodePowerShellCommand(args[i+1].Value)
			if !ok {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: invalid PowerShell encoded command")
			}
			return script, dialectPowerShell, i + 1, true, nil
		case "-file", "-filewithargs", "-help":
			return "", dialectAuto, 0, false, nil
		case "-configurationfile", "-configurationname", "-custompipename",
			"-encodedarguments", "-executionpolicy",
			"-inputformat", "-outputformat", "-settingsfile", "-windowstyle",
			"-workingdirectory", "-psconsolefile", "-version":
			if !strings.Contains(flag, ":") {
				i++
				if i >= len(args) {
					return "", dialectAuto, 0, false, errors.New("shell command analysis: PowerShell option without value")
				}
			}
		case "-interactive", "-login", "-mta", "-noexit", "-nologo", "-noninteractive",
			"-noprofile", "-noprofileloadtime", "-sta":
		default:
			if !strings.HasPrefix(flag, "-") {
				return "", dialectAuto, 0, false, nil
			}
			return "", dialectAuto, 0, false, errors.New("shell command analysis: unsupported PowerShell option")
		}
	}
	return "", dialectAuto, 0, false, nil
}

func projectedCMDScript(args []ShellArgument) (string, commandDialect, int, bool, error) {
	for i := 1; i < len(args); i++ {
		if args[i].Expands {
			return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic cmd option")
		}
		flag := strings.ToLower(args[i].Value)
		switch {
		case flag == "/c" || flag == "/k":
			if i+1 >= len(args) {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: cmd command option without value")
			}
			script, ok := joinProjectedScript(args[i+1:])
			if !ok {
				return "", dialectAuto, 0, false, errors.New("shell command analysis: dynamic cmd command input")
			}
			return script, dialectCMD, i + 1, true, nil
		case flag == "/a" || flag == "/d" || flag == "/q" || flag == "/s" || flag == "/u" ||
			strings.HasPrefix(flag, "/t:") || strings.HasPrefix(flag, "/e:") ||
			strings.HasPrefix(flag, "/f:") || strings.HasPrefix(flag, "/v:"):
		default:
			if !strings.HasPrefix(flag, "/") {
				return "", dialectAuto, 0, false, nil
			}
			return "", dialectAuto, 0, false, errors.New("shell command analysis: unsupported cmd option")
		}
	}
	return "", dialectAuto, 0, false, nil
}

func joinProjectedScript(args []ShellArgument) (string, bool) {
	values := make([]string, len(args))
	for i := range args {
		if args[i].Expands {
			return "", false
		}
		values[i] = args[i].Value
	}
	return strings.Join(values, " "), true
}

func interpreterHeredoc(args []*syntax.Word, redirects []*syntax.Redirect) (string, bool) {
	if !shellReadsStdin(args) {
		return "", false
	}
	for i := len(redirects) - 1; i >= 0; i-- {
		redirect := redirects[i]
		fd := defaultRedirectFD(redirect.Op)
		if redirect.N != nil {
			if redirect.N.Value != "0" {
				continue
			}
			fd = 0
		}
		if fd != 0 {
			continue
		}
		if (redirect.Op == syntax.Hdoc || redirect.Op == syntax.DashHdoc || redirect.Op == syntax.WordHdoc) &&
			redirect.Hdoc != nil {
			return staticWord(redirect.Hdoc)
		}
		return "", false
	}
	return "", false
}

func shellReadsStdin(args []*syntax.Word) bool {
	name, ok := commandName(args)
	if !ok || !isShellInterpreter(commandProgram(name)) {
		return false
	}
	stdin := false
	for i := 1; i < len(args); i++ {
		flag, ok := staticWord(args[i])
		if !ok {
			return false
		}
		if flag == "--" {
			return stdin || i+1 == len(args)
		}
		if flag == "-o" || flag == "-O" || flag == "--rcfile" || flag == "--init-file" {
			i++
			continue
		}
		if isShellCommandFlag(flag) {
			return false
		}
		if flag == "-" {
			stdin = true
			continue
		}
		if !strings.HasPrefix(flag, "-") {
			return stdin
		}
		if len(flag) > 1 && flag[0] == '-' && !strings.HasPrefix(flag, "--") &&
			strings.ContainsRune(flag[1:], 's') {
			stdin = true
		}
	}
	return true
}

func evalScript(source string, args []*syntax.Word) (string, bool) {
	name, ok := commandName(args)
	if !ok || commandProgram(name) != "eval" || len(args) < 2 {
		return "", false
	}
	return joinScriptWords(source, args[1:])
}

func sshScript(source string, args []*syntax.Word) (string, ShellWrapper, bool) {
	name, _ := commandName(args)
	if commandProgram(name) != "ssh" {
		return "", ShellWrapper{}, false
	}
	inner, _ := commandAfterWrapper(args, sshWrapper)
	inner, _ = commandAfterWrapper(inner, sshWrapper)
	script, ok := joinScriptWords(source, inner)
	wrapper, err := wrapperProjection(source, args, inner)
	return script, wrapper, ok && err == nil
}

func commandName(args []*syntax.Word) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	return staticWord(args[0])
}

func isShellCommandFlag(flag string) bool {
	if len(flag) < 2 || flag[0] != '-' || strings.HasPrefix(flag, "--") {
		return false
	}
	return strings.ContainsRune(flag[1:], 'c')
}

func isShellInterpreter(name string) bool {
	switch name {
	case "sh", "bash", "dash", "zsh", "ksh", "mksh":
		return true
	default:
		return false
	}
}

func staticWord(word *syntax.Word) (string, bool) {
	var b strings.Builder
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			b.WriteString(part.Value)
		case *syntax.SglQuoted:
			b.WriteString(part.Value)
		case *syntax.DblQuoted:
			for _, nested := range part.Parts {
				lit, ok := nested.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func scriptWord(source string, word *syntax.Word) (string, bool) {
	if len(word.Parts) == 1 {
		switch part := word.Parts[0].(type) {
		case *syntax.SglQuoted:
			return part.Value, true
		case *syntax.DblQuoted:
			start := part.Left.Offset() + 1
			end := part.Right.Offset()
			if start <= end && end <= uint(len(source)) {
				return source[start:end], true
			}
			return "", false
		}
	}
	return staticWord(word)
}

func joinScriptWords(source string, words []*syntax.Word) (string, bool) {
	values := make([]string, len(words))
	for i, word := range words {
		value, ok := scriptWord(source, word)
		if !ok {
			return "", false
		}
		values[i] = value
	}
	return strings.Join(values, " "), true
}

func commandBase(command string) string {
	if i := strings.LastIndexAny(command, `/\`); i >= 0 {
		command = command[i+1:]
	}
	return strings.ToLower(command)
}

func commandProgram(command string) string {
	name := commandBase(command)
	for _, suffix := range []string{".exe", ".cmd", ".bat", ".com"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}
