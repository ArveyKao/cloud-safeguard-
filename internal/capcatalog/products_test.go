package capcatalog

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/arveykao/cloud-safeguard/internal/model"
)

const fixtureAWS = `{"cloud":"aws","source":"fixture","fetched":"2026-11-30","services":[
 {"service":"demo","title":"Demo Service","actions":[
  {"name":"DescribeThings","access":"list","resource_level":false},
  {"name":"DescribeThing","access":"read","resource_level":true},
  {"name":"DescribeThingSecret","access":"read","resource_level":true},
  {"name":"GetThing","access":"read","resource_level":true},
  {"name":"GetPasswordData","access":"read","resource_level":true},
  {"name":"Getaway","access":"write","resource_level":true},
  {"name":"Scan","access":"read","resource_level":true},
  {"name":"StartThing","access":"write","resource_level":true},
  {"name":"StopThing","access":"write","resource_level":true},
  {"name":"TagResource","access":"tagging","resource_level":true},
  {"name":"CreateThing","access":"write","resource_level":true},
  {"name":"DeleteThing","access":"write","resource_level":true},
  {"name":"PutThingPolicy","access":"permissions","resource_level":true},
  {"name":"FrobnicateThing","access":"write","resource_level":true},
  {"name":"UpdateThingRole","access":"write","resource_level":true}
 ]},
 {"service":"iam","title":"IAM","actions":[{"name":"ListUsers","access":"list"}]},
 {"service":"s3","title":"S3","actions":[{"name":"GetBucketPolicy","access":"read"}]},
 {"service":"cloudtrail","title":"CloudTrail","actions":[
  {"name":"DescribeTrails","access":"list"},{"name":"StopLogging","access":"write","resource_level":true}]},
 {"service":"ssm","title":"Systems Manager","actions":[
  {"name":"DescribeInstanceInformation","access":"list"},
  {"name":"SendCommand","access":"write","resource_level":true}]}
]}`

const fixtureAliyun = `{"cloud":"aliyun","source":"fixture","fetched":"2026-11-30","services":[
 {"service":"rds","title":"ApsaraDB RDS","products":["Rds"],"actions":[
  {"name":"DescribeDBInstances","access":"list","resource_level":true},
  {"name":"ModifyDBInstanceDescription","access":"update","resource_level":true},
  {"name":"ModifySecurityIps","access":"update","resource_level":true},
  {"name":"RestartDBInstance","access":"update","risk":"high","resource_level":true},
  {"name":"CreateDBInstance","access":"create","charge":"paid","resource_level":true},
  {"name":"ModifyDBInstanceSpec","access":"update","charge":"paid","resource_level":true},
  {"name":"DescribeAccountPassword","access":"read","resource_level":true},
  {"name":"GrantAccountPrivilege","access":"update","resource_level":true},
  {"name":"MysteryThing","access":"unknown","resource_level":true},
  {"name":"DescribeMystery","access":"unknown","resource_level":true},
  {"name":"Describe95Percentile","access":"read","resource_level":true},
  {"name":"UntagResources","access":"read","resource_level":true},
  {"name":"UnTagResources","access":"delete","risk":"high"}
 ]},
 {"service":"ram","title":"RAM","actions":[{"name":"ListUsers","access":"list"}]},
 {"service":"ecs","title":"ECS","actions":[{"name":"DescribeInstances","access":"list"}]}
]}`

func withFixtureCatalogs(t *testing.T) {
	t.Helper()
	saved := embeddedCatalogs
	embeddedCatalogs = map[model.ProviderType][]byte{
		model.ProviderAWS: []byte(fixtureAWS), model.ProviderAliyun: []byte(fixtureAliyun),
	}
	resetProducts()
	t.Cleanup(func() { embeddedCatalogs = saved; resetProducts() })
}

func TestProductActionLevels(t *testing.T) {
	withFixtureCatalogs(t)
	for _, c := range []struct {
		prov          model.ProviderType
		service, name string
		want          string
	}{
		{model.ProviderAWS, "demo", "DescribeThings", "read"},
		{model.ProviderAWS, "demo", "Scan", "read"},
		{model.ProviderAWS, "demo", "DescribeThingSecret", "full"}, // reveals a secret
		{model.ProviderAWS, "demo", "GetPasswordData", "full"},
		{model.ProviderAWS, "demo", "StartThing", "write"},
		{model.ProviderAWS, "demo", "TagResource", "write"},
		{model.ProviderAWS, "demo", "CreateThing", "full"},
		{model.ProviderAWS, "demo", "DeleteThing", "full"},
		{model.ProviderAWS, "demo", "FrobnicateThing", "full"}, // unknown verb fails towards full
		{model.ProviderAWS, "demo", "Getaway", "full"},
		{model.ProviderAWS, "demo", "PutThingPolicy", "never"},
		{model.ProviderAWS, "demo", "UpdateThingRole", "never"},
		{model.ProviderAWS, "cloudtrail", "DescribeTrails", "read"},
		{model.ProviderAWS, "cloudtrail", "StopLogging", "never"}, // audit trail is read-only
		{model.ProviderAWS, "ssm", "SendCommand", "never"},
		{model.ProviderAliyun, "rds", "DescribeDBInstances", "read"},
		{model.ProviderAliyun, "rds", "ModifyDBInstanceDescription", "write"},
		{model.ProviderAliyun, "rds", "RestartDBInstance", "full"},    // high risk
		{model.ProviderAliyun, "rds", "ModifyDBInstanceSpec", "full"}, // costs money
		{model.ProviderAliyun, "rds", "CreateDBInstance", "full"},
		{model.ProviderAliyun, "rds", "DescribeAccountPassword", "full"},
		{model.ProviderAliyun, "rds", "GrantAccountPrivilege", "never"},
		{model.ProviderAliyun, "rds", "MysteryThing", "full"},
		{model.ProviderAliyun, "rds", "DescribeMystery", "read"}, // unlabelled, read verb
		// One action listed twice in different case: the strictest level.
		{model.ProviderAliyun, "rds", "UntagResources", "full"},
		{model.ProviderAliyun, "rds", "UnTagResources", "full"},
	} {
		got, ok := ActionLevel(c.prov, c.service, c.name)
		if !ok || got != c.want {
			t.Errorf("%s %s:%s = %q (%v), want %q", c.prov, c.service, c.name, got, ok, c.want)
		}
	}
	// Identity services and curated resource types are not products.
	for _, c := range []struct {
		prov    model.ProviderType
		service string
	}{{model.ProviderAWS, "iam"}, {model.ProviderAWS, "s3"}, {model.ProviderAliyun, "ram"}, {model.ProviderAliyun, "ecs"}} {
		if _, ok := LookupProduct(c.prov, c.service); ok {
			t.Errorf("%s %s should not be a product", c.prov, c.service)
		}
	}
}

func renderProduct(t *testing.T, prov model.ProviderType, service string, perm Permission, resource string) []byte {
	t.Helper()
	tpl, ok := LookupAccessTemplate(prov, service, perm)
	if !ok {
		t.Fatalf("no template %s %s %s", prov, service, perm)
	}
	doc, err := RenderPolicy(tpl.Capability, map[string]string{ResourceNameParam: resource})
	if err != nil {
		t.Fatalf("render %s: %v", tpl.Capability.ID, err)
	}
	return doc
}

// effective returns the product's catalog actions a key allows on resource
// (Allow matches, no Deny matches).
func effective(t *testing.T, doc []byte, service, resource string) map[string]bool {
	t.Helper()
	var d struct {
		Statement []struct {
			Effect   string
			Action   []string
			Resource any
		}
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	match := func(pattern, action string) bool {
		if strings.HasSuffix(pattern, "*") {
			return strings.HasPrefix(action, strings.TrimSuffix(pattern, "*"))
		}
		return pattern == action
	}
	byProv, _ := products()
	out := map[string]bool{}
	for _, prov := range byProv {
		p := prov[service]
		if p == nil {
			continue
		}
		for name := range p.actions {
			full := service + ":" + name
			allowed, denied := false, false
			for _, st := range d.Statement {
				res := st.Resource
				if st.Effect == "Allow" && res != "*" && res != resource {
					continue
				}
				for _, a := range st.Action {
					if match(a, full) {
						if st.Effect == "Deny" {
							denied = true
						} else {
							allowed = true
						}
					}
				}
			}
			if allowed && !denied {
				out[name] = true
			}
		}
	}
	return out
}

func TestProductKeysAllowOnlyTheirLevel(t *testing.T) {
	withFixtureCatalogs(t)
	want := map[Permission]string{
		PermissionRead:  "DescribeThing,DescribeThings,GetThing,Scan",
		PermissionWrite: "DescribeThing,DescribeThings,GetThing,Scan,StartThing,StopThing,TagResource",
		PermissionFull: "CreateThing,DeleteThing,DescribeThing,DescribeThingSecret,DescribeThings,FrobnicateThing," +
			"GetPasswordData,GetThing,Getaway,Scan,StartThing,StopThing,TagResource",
	}
	for perm, list := range want {
		for _, res := range []string{"*", "arn:aws:demo:us-east-1:123456789012:thing/a"} {
			doc := renderProduct(t, model.ProviderAWS, "demo", perm, res)
			got := effective(t, doc, "demo", res)
			var names []string
			for n := range got {
				names = append(names, n)
			}
			sort.Strings(names)
			if strings.Join(names, ",") != list {
				t.Errorf("%s on %s allows %v, want %s\n%s", perm, res, names, list, doc)
			}
			if !strings.Contains(string(doc), `"iam:*"`) {
				t.Errorf("%s key lacks the identity deny", perm)
			}
		}
	}
	// On one resource, listing still works on every resource; the rest
	// only on the named one.
	doc := renderProduct(t, model.ProviderAWS, "demo", PermissionFull, "arn:aws:demo:us-east-1:123456789012:thing/a")
	other := effective(t, doc, "demo", "arn:aws:demo:us-east-1:123456789012:thing/b")
	if len(other) != 1 || !other["DescribeThings"] {
		t.Errorf("on another resource the key allows %v, want only DescribeThings", other)
	}
}

func TestCompressionDeniesTheRestOfAWildcardGroup(t *testing.T) {
	withFixtureCatalogs(t)
	byProv, _ := products()
	p := byProv[model.ProviderAWS]["demo"]
	allowed := map[string]bool{"DescribeThing": true, "DescribeThings": true}
	// Force a wildcard by making the group large.
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("DescribeExtra%02d", i)
		p.actions[name] = catalogAction{Name: name, Access: "read"}
		allowed[name] = true
	}
	allow, deny := compressActions(p, allowed, nil)
	if !contains(allow, "demo:Describe*") || !contains(deny, "demo:DescribeThingSecret") {
		t.Errorf("allow=%v deny=%v", allow, deny)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestProductResourceMustBeOfTheProduct(t *testing.T) {
	withFixtureCatalogs(t)
	tpl, _ := LookupAccessTemplate(model.ProviderAWS, "demo", PermissionRead)
	for _, bad := range []string{"arn:aws:s3:::bucket", "arn:aws:demo:*", "demo", "arn:aws:demo:x\",\"Action\":\"*", ""} {
		if err := ValidateParams(tpl.Capability, map[string]string{ResourceNameParam: bad}); err == nil {
			t.Errorf("resource %q accepted", bad)
		}
	}
}

func TestProductCheckRefusesADriftedKey(t *testing.T) {
	withFixtureCatalogs(t)
	tpl, _ := LookupAccessTemplate(model.ProviderAWS, "demo", PermissionWrite)
	for _, extra := range []string{`"demo:Create*"`, `"demo:PutThingPolicy"`, `"demo:Nothing"`, `"other:GetThing"`, `"demo:G*t"`} {
		doc := strings.Replace(string(renderProduct(t, model.ProviderAWS, "demo", PermissionWrite, "*")), `"Action":[`, `"Action":[`+extra+`,`, 1)
		if err := checkProductPolicy(tpl, []byte(doc)); err == nil {
			t.Errorf("check accepted a key with %s", extra)
		}
	}
	// A Deny only counts when it is unconditional and on every resource, and
	// matching ignores case as the clouds do.
	full := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["demo:*"],"Resource":"*"},` +
		`{"Effect":"Deny","Action":["demo:PutThingPolicy","demo:UpdateThingRole","demo:CreateThing","demo:DeleteThing","demo:FrobnicateThing","demo:Getaway","demo:DescribeThingSecret","demo:GetPasswordData"],"Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`
	if err := checkProductPolicy(tpl, []byte(full)); err == nil {
		t.Error("a conditional Deny was credited")
	}
	if err := checkProductPolicy(tpl, []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["demo:creatething"],"Resource":"*"}]}`)); err == nil {
		t.Error("a lower-case spelling of a full action passed a write key's check")
	}
	// And the stored-row path: a capability borrowing the ID is refused.
	cap := tpl.Capability
	cap.PolicyTemplate = strings.Replace(cap.PolicyTemplate, `"Action":[`, `"Action":["demo:Create*",`, 1)
	if _, err := RenderPolicy(cap, map[string]string{ResourceNameParam: "*"}); err == nil {
		t.Error("a capability borrowing a product ID with a wider policy rendered")
	}
}

func TestProductLevelsOffered(t *testing.T) {
	withFixtureCatalogs(t)
	p, ok := LookupProduct(model.ProviderAliyun, "rds")
	if !ok || len(p.Levels) != 3 {
		t.Fatalf("rds levels = %v", p.Levels)
	}
	if got := SearchProducts(model.ProviderAliyun, "apsara rds"); len(got) != 1 || got[0].Service != "rds" {
		t.Errorf("search = %+v", got)
	}
	if got := SearchProducts(model.ProviderAWS, ""); len(got) != 3 { // demo, cloudtrail, ssm
		t.Errorf("all AWS products = %+v", got)
	}
	notable := Notable(model.ProviderAliyun, "rds", PermissionFull, 10)
	if strings.Join(notable, ",") != "CreateDBInstance,DescribeAccountPassword,ModifyDBInstanceSpec,RestartDBInstance,UnTagResources,UntagResources" {
		t.Errorf("notable = %v", notable)
	}
}

// ---- the real, embedded catalogs ----

func TestEmbeddedCatalogKeysAllFitAndCheck(t *testing.T) {
	resetProducts()
	if len(embeddedCatalogs) == 0 {
		t.Skip("no embedded catalogs")
	}
	arn := map[model.ProviderType]string{model.ProviderAWS: "arn:aws:%s:us-east-1:123456789012:thing/" + strings.Repeat("n", 200),
		model.ProviderAliyun: "acs:%s:cn-hangzhou:1234567890123456:thing/" + strings.Repeat("n", 200)}
	for _, prov := range []model.ProviderType{model.ProviderAWS, model.ProviderAliyun} {
		all := SearchProducts(prov, "")
		if len(all) < 200 {
			t.Errorf("%s: only %d products", prov, len(all))
		}
		missing := 0
		for _, p := range all {
			if len(p.Levels) < 3 {
				missing++
			}
			for _, perm := range p.Levels {
				tpl, _ := LookupAccessTemplate(prov, p.Service, perm)
				for _, res := range []string{"*", strings.Replace(arn[prov], "%s", p.Service, 1)} {
					if ValidateParams(tpl.Capability, map[string]string{ResourceNameParam: res}) != nil {
						continue // this level is offered on "*" only
					}
					doc := renderProduct(t, prov, p.Service, perm, res)
					if len(doc) > maxPolicyLength {
						t.Errorf("%s %s %s: %d characters", prov, p.Service, perm, len(doc))
					}
				}
			}
		}
		t.Logf("%s: %d products, %d without all three levels", prov, len(all), missing)
	}
}

func TestNeverListNamesRealActions(t *testing.T) {
	resetProducts()
	if len(embeddedCatalogs) == 0 {
		t.Skip("no embedded catalogs")
	}
	known := map[string]bool{}
	for prov, raw := range embeddedCatalogs {
		file, err := parseCatalog(raw)
		if err != nil {
			t.Fatalf("%s: %v", prov, err)
		}
		for _, s := range file.Services {
			for _, a := range s.Actions {
				known[string(prov)+" "+s.Service+":"+a.Name] = true
			}
		}
	}
	var unknown []string
	for _, lists := range []map[model.ProviderType]map[string]bool{neverActions, secretReads} {
		for prov, list := range lists {
			for action := range list {
				if !known[string(prov)+" "+action] {
					unknown = append(unknown, string(prov)+" "+action)
				}
			}
		}
	}
	for prov, list := range roleOnlyDeny {
		for _, action := range list {
			if !strings.HasSuffix(action, ":*") && !known[string(prov)+" "+action] {
				unknown = append(unknown, string(prov)+" "+action)
			}
		}
	}
	if len(unknown) > 0 {
		t.Errorf("not in any catalog (misspelt, or gone): %v", unknown)
	}
}

// The review's findings on Glue (2026-11-30): code runs with an existing
// role, and job arguments may hold secrets.
func TestEmbeddedGlueFindings(t *testing.T) {
	resetProducts()
	if len(embeddedCatalogs) == 0 {
		t.Skip("no embedded catalogs")
	}
	for name, want := range map[string]string{
		"RunStatement": "never", "UpdateTrigger": "never", "StartTrigger": "never", "StartJobRun": "never",
		"GetJobRun": "full", "GetJobRuns": "full", "GetTriggers": "full", "GetTables": "read",
	} {
		if got, ok := ActionLevel(model.ProviderAWS, "glue", name); !ok || got != want {
			t.Errorf("glue:%s = %q (%v), want %s", name, got, ok, want)
		}
	}
	for _, a := range []string{"glue:RunStatement", "ssm:SendCommand", "cloudtrail:StopLogging", "s3:PutBucketPolicy"} {
		found := false
		for _, d := range RoleDenyActions(model.ProviderAWS) {
			found = found || d == a
		}
		if !found {
			t.Errorf("the AWS role does not deny %s", a)
		}
	}
}

// A digit after the verb does not make a new verb: Describe95Percentile is a
// Describe action, so it does not stop the Describe* wildcard.
func TestVerbIgnoresDigits(t *testing.T) {
	if v := verbOf("Describe95Percentile"); v != "Describe" {
		t.Fatalf("verbOf = %q", v)
	}
}
