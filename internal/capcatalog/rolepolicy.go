package capcatalog

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/arveykao/cloud-safeguard/internal/model"
)

// The cloud role's permissions policy (CONTRACT §17.15). With product access
// the role allows every action and denies what no key may ever allow; each
// key then narrows it to one product and level. The console shows this
// policy (web/src/app/rolePolicy.ts, kept identical by a test).

// RoleDenyActions is the role's Deny list: identity, accounts and billing,
// every way of getting other credentials from STS, and the never-actions.
func RoleDenyActions(prov model.ProviderType) []string {
	seen := map[string]bool{}
	add := func(a string) { seen[a] = true }
	if prov == model.ProviderAWS {
		for _, a := range denyActionsOf(AWSDenyStatement) {
			add(a)
		}
	} else {
		add("ram:*")
		add("sts:AssumeRole")
	}
	for service, never := range neverServices[prov] {
		if never && service != "sts" {
			add(service + ":*")
		}
	}
	for _, action := range roleOnlyDeny[prov] {
		if !seen[strings.SplitN(action, ":", 2)[0]+":*"] {
			add(action)
		}
	}
	for action, never := range neverActions[prov] {
		if never && !seen[strings.SplitN(action, ":", 2)[0]+":*"] {
			add(action)
		}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// RolePermissions is the role's permissions policy, indented as the console
// shows it.
func RolePermissions(prov model.ProviderType) string {
	doc := map[string]any{
		"Version": policyVersion(prov),
		"Statement": []any{
			map[string]any{"Effect": "Allow", "Action": "*", "Resource": "*"},
			map[string]any{"Effect": "Deny", "Action": RoleDenyActions(prov), "Resource": "*"},
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return string(raw)
}

func denyActionsOf(statement string) []string {
	var st struct{ Action []string }
	_ = json.Unmarshal([]byte(statement), &st)
	return st.Action
}
