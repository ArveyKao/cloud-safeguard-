package main

import "testing"

func TestMapAWSAccess(t *testing.T) {
	cases := []struct {
		name                   string
		perm, tag, write, list bool
		want                   string
	}{
		{"permissions wins over all", true, true, true, true, "permissions"},
		{"tagging over write/list", false, true, true, true, "tagging"},
		{"write over list", false, false, true, true, "write"},
		{"list", false, false, false, true, "list"},
		{"read default", false, false, false, false, "read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mapAWSAccess(tc.perm, tc.tag, tc.write, tc.list)
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestMapAliyunAccess(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"get", "read"},
		{"list", "list"},
		{"create", "create"},
		{"update", "update"},
		{"delete", "delete"},
		{"", "unknown"},
		{"other", "unknown"},
		{"GET", "unknown"},
	}
	for _, tc := range cases {
		if got := mapAliyunAccess(tc.in); got != tc.want {
			t.Errorf("mapAliyunAccess(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestMergeAction(t *testing.T) {
	a := Action{Name: "X", Access: "list", ResourceLevel: true}
	b := Action{Name: "X", Access: "write", Risk: "high", Charge: "paid", ResourceLevel: false}
	got := mergeAction(a, b)
	if got.Access != "write" {
		t.Errorf("access=%q want write", got.Access)
	}
	if got.Risk != "high" {
		t.Errorf("risk=%q want high", got.Risk)
	}
	if got.Charge != "paid" {
		t.Errorf("charge=%q want paid", got.Charge)
	}
	if got.ResourceLevel {
		t.Errorf("resource_level should be false when any occurrence is false")
	}

	// More dangerous access wins in either order.
	c := mergeAction(
		Action{Access: "permissions", ResourceLevel: true},
		Action{Access: "delete", ResourceLevel: true},
	)
	if c.Access != "permissions" {
		t.Errorf("permissions should beat delete, got %q", c.Access)
	}
	d := mergeAction(
		Action{Access: "unknown", ResourceLevel: true},
		Action{Access: "permissions", ResourceLevel: true},
	)
	if d.Access != "unknown" {
		t.Errorf("unknown should beat permissions, got %q", d.Access)
	}

	// Both resource_level true stays true.
	e := mergeAction(
		Action{Access: "read", ResourceLevel: true},
		Action{Access: "read", ResourceLevel: true},
	)
	if !e.ResourceLevel {
		t.Errorf("resource_level should stay true")
	}

	// Danger order table.
	order := []string{"list", "read", "tagging", "update", "write", "create", "delete", "permissions", "unknown"}
	for i := 0; i < len(order)-1; i++ {
		m := mergeAction(Action{Access: order[i]}, Action{Access: order[i+1]})
		if m.Access != order[i+1] {
			t.Errorf("merge(%s,%s)=%s want %s", order[i], order[i+1], m.Access, order[i+1])
		}
	}
}

func TestAliyunServiceTitle(t *testing.T) {
	names := map[string]string{
		"ecs": "Elastic Compute Service",
		"vpc": "Virtual Private Cloud",
	}
	if got := aliyunServiceTitle("ecs", []string{"Ecs"}, names); got != "Elastic Compute Service" {
		t.Fatalf("prefix match: got %q", got)
	}
	// Prefix has no product; use first contributing.
	if got := aliyunServiceTitle("ram", []string{"Ecs", "Vpc"}, names); got != "Elastic Compute Service" {
		t.Fatalf("first contributing: got %q", got)
	}
}
