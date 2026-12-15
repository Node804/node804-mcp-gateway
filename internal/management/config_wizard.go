package management

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Node804/mcp-gateway/internal/gateway"
)

type envFieldView struct {
	Name, Description, Format, Value                   string
	Choices                                            []string
	Required, Lockable, IsBool, BoolTrue, IsNum, Fixed bool
	IsSelect                                           bool
}

type secretFieldView struct {
	Name, Description string
	Configured, Req   bool
}

type configColView struct {
	Name, Title, Type string
	IsSecret, IsBool  bool
}

type configCellView struct {
	Col, Value       string
	IsSecret, IsBool bool
	BoolTrue         bool
}

type configRowView struct {
	Index int
	Cells []configCellView
}

type configFileView struct {
	ID, DeliverEnv, Format, ArrayKey, RawJSON string
	Columns                                   []configColView
	Rows                                      []configRowView
}

func (a *App) availableRoles(rec record) ([]string, []string) {
	assignedSet := map[string]bool{}
	if groups, err := a.repo.listRoleGroups(); err == nil {
		for _, g := range groups {
			if _, ok := g.Grants[rec.ID]; ok {
				assignedSet[g.Name] = true
			}
		}
	}
	for _, roles := range rec.Tools {
		for _, role := range roles {
			assignedSet[role] = true
		}
	}
	assigned := make([]string, 0, len(assignedSet))
	for role := range assignedSet {
		if role != "" {
			assigned = append(assigned, role)
		}
	}
	sort.Strings(assigned)
	var unassigned []string
	for _, role := range a.allKnownRoleNames() {
		if !assignedSet[role] {
			unassigned = append(unassigned, role)
		}
	}
	return assigned, unassigned
}

func buildConfigurationWizard(rec record, owner string, cfg environmentConfiguration, cv *configurationView) {
	if rec.NodeManifestYAML != "" {
		if m, err := parseNodeManifest(rec.NodeManifestYAML); err == nil {
			cv.HasManifest = true
			buildManifestEnvFields(rec, m, owner, cfg, cv)
			buildManifestConfigFiles(m, owner, cfg, cv)
			return
		}
	}
	buildGenericFallbackWizard(rec, cfg, cv)
}

func ownerMatchesScope(owner, scope string) bool {
	if scope == "" {
		scope = "shared"
	}
	if owner == "global" {
		return scope == "shared"
	}
	return scope == "per-user"
}

func buildManifestEnvFields(rec record, m nodeManifest, owner string, cfg environmentConfiguration, cv *configurationView) {
	seenVals := map[string]bool{}
	seenSecrets := map[string]bool{}
	for _, e := range m.Env {
		if e.Hidden {
			continue
		}
		if e.Secret {
			appendManifestSecretField(rec, e, owner, cfg, seenSecrets, cv)
			continue
		}
		if rec.Mode != gateway.Global && !ownerMatchesScope(owner, e.Scope) {
			continue
		}
		seenVals[e.Name] = true
		val := e.Default
		if e.Fixed != "" {
			val = e.Fixed
		}
		if saved, ok := cfg.Values[e.Name]; ok {
			val = saved
		}
		cv.EnvFields = append(cv.EnvFields, makeEnvFieldView(e, val))
	}
	appendExtraEnvAndSecrets(cfg, seenVals, seenSecrets, cv)
	for _, name := range rec.PredictedSecrets {
		if !seenSecrets[name] && !slicesContains(cv.PredictedSecrets, name) {
			cv.PredictedSecrets = append(cv.PredictedSecrets, name)
		}
	}
	sort.Strings(cv.PredictedSecrets)
}

func appendManifestSecretField(rec record, e nodeEnvVar, owner string, cfg environmentConfiguration, seenSecrets map[string]bool, cv *configurationView) {
	scope := e.Scope
	if scope == "" {
		scope = "per-user"
	}
	if rec.Mode != gateway.Global && !ownerMatchesScope(owner, scope) {
		if owner == "global" && scope == "per-user" && !slicesContains(cv.PredictedSecrets, e.Name) {
			cv.PredictedSecrets = append(cv.PredictedSecrets, e.Name)
		}
		return
	}
	seenSecrets[e.Name] = true
	_, configured := cfg.Secrets[e.Name]
	cv.SecretFields = append(cv.SecretFields, secretFieldView{Name: e.Name, Description: e.Description, Configured: configured, Req: e.Required})
}

func slicesContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func makeEnvFieldView(e nodeEnvVar, val string) envFieldView {
	f := envFieldView{
		Name:        e.Name,
		Description: e.Description,
		Format:      e.Format,
		Value:       val,
		Choices:     e.Choices,
		Required:    e.Required,
		Lockable:    e.Lockable,
		Fixed:       e.Fixed != "",
		IsBool:      e.Format == "boolean",
		BoolTrue:    strings.EqualFold(val, "true") || val == "1",
		IsNum:       e.Format == "number",
		IsSelect:    len(e.Choices) > 0,
	}
	return f
}

func buildGenericFallbackWizard(rec record, cfg environmentConfiguration, cv *configurationView) {
	appendExtraEnvAndSecrets(cfg, map[string]bool{}, map[string]bool{}, cv)
	for _, name := range rec.PredictedSecrets {
		if _, ok := cfg.Secrets[name]; !ok {
			cv.SecretFields = append(cv.SecretFields, secretFieldView{Name: name})
		}
	}
	var envNames []string
	for k := range cfg.ConfigFiles {
		envNames = append(envNames, k)
	}
	sort.Strings(envNames)
	for _, envName := range envNames {
		cv.ConfigFiles = append(cv.ConfigFiles, configFileView{
			ID:         strings.ToLower(envName),
			DeliverEnv: envName,
			Format:     "json",
			RawJSON:    cfg.ConfigFiles[envName],
		})
	}
}

func appendExtraEnvAndSecrets(cfg environmentConfiguration, seenVals, seenSecrets map[string]bool, cv *configurationView) {
	var extraVals []string
	for k := range cfg.Values {
		if !seenVals[k] {
			extraVals = append(extraVals, k)
		}
	}
	sort.Strings(extraVals)
	for _, k := range extraVals {
		cv.EnvFields = append(cv.EnvFields, envFieldView{Name: k, Value: cfg.Values[k]})
	}
	var extraSecrets []string
	for k := range cfg.Secrets {
		if !seenSecrets[k] {
			extraSecrets = append(extraSecrets, k)
		}
	}
	sort.Strings(extraSecrets)
	for _, k := range extraSecrets {
		cv.SecretFields = append(cv.SecretFields, secretFieldView{Name: k, Configured: true})
	}
}

func buildManifestConfigFiles(m nodeManifest, owner string, cfg environmentConfiguration, cv *configurationView) {
	for _, cf := range m.ConfigFiles {
		if cf.Deliver.Env == "" {
			continue
		}
		raw := cfg.ConfigFiles[cf.Deliver.Env]
		if raw == "" && owner == "global" && cf.Default != nil {
			if b, err := json.MarshalIndent(cf.Default, "", "  "); err == nil {
				raw = string(b)
			}
		}
		view := configFileView{ID: cf.ID, DeliverEnv: cf.Deliver.Env, Format: cf.Format, RawJSON: raw}
		if arrayKey, cols := extractSchemaArrayColumns(cf.Schema); arrayKey != "" {
			view.ArrayKey = arrayKey
			view.Columns = cols
			view.Rows = parseConfigFileRows(raw, arrayKey, cols)
		}
		cv.ConfigFiles = append(cv.ConfigFiles, view)
	}
}

func extractSchemaArrayColumns(schema map[string]any) (string, []configColView) {
	props, _ := schema["properties"].(map[string]any)
	for key, rawProp := range props {
		prop, _ := rawProp.(map[string]any)
		if prop["type"] != "array" {
			continue
		}
		items, _ := prop["items"].(map[string]any)
		itemProps, _ := items["properties"].(map[string]any)
		if len(itemProps) == 0 {
			continue
		}
		var colNames []string
		for colName, rawCol := range itemProps {
			col, _ := rawCol.(map[string]any)
			if ui, _ := col["x-node804-ui"].(map[string]any); ui != nil && ui["hidden"] == true {
				continue
			}
			colNames = append(colNames, colName)
		}
		sort.Strings(colNames)
		cols := make([]configColView, 0, len(colNames))
		for _, colName := range colNames {
			col, _ := itemProps[colName].(map[string]any)
			title, _ := col["title"].(string)
			if title == "" {
				title = colName
			}
			typ, _ := col["type"].(string)
			writeOnly, _ := col["writeOnly"].(bool)
			cols = append(cols, configColView{Name: colName, Title: title, Type: typ, IsSecret: writeOnly || isSecretEnvKey(colName), IsBool: typ == "boolean"})
		}
		return key, cols
	}
	return "", nil
}

func parseConfigFileRows(raw, arrayKey string, cols []configColView) []configRowView {
	var doc map[string]any
	if strings.TrimSpace(raw) == "" || json.Unmarshal([]byte(raw), &doc) != nil {
		return nil
	}
	items, _ := doc[arrayKey].([]any)
	rows := make([]configRowView, 0, len(items))
	for idx, rawItem := range items {
		obj, _ := rawItem.(map[string]any)
		cells := make([]configCellView, 0, len(cols))
		for _, col := range cols {
			val := ""
			if obj != nil && obj[col.Name] != nil && !col.IsSecret {
				val = fmt.Sprint(obj[col.Name])
			}
			cells = append(cells, configCellView{
				Col: col.Name, Value: val, IsSecret: col.IsSecret, IsBool: col.IsBool,
				BoolTrue: strings.EqualFold(val, "true"),
			})
		}
		rows = append(rows, configRowView{Index: idx, Cells: cells})
	}
	return rows
}
