package capcatalog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/arveykao/cloud-safeguard/internal/model"
)

// Product access (CONTRACT §17.15).
//
// Besides the hand-written resource types in access.go, an agent can ask for
// read, write or full access to any product (service) of a cloud. The actions
// of each product come from the cloud's own machine-readable catalog, fetched
// by cmd/catgen into catalogdata/ and embedded in the binary. The catalog holds
// facts (the cloud's own access labels); this file decides what they mean:
//
//	read   list and read actions
//	write  read, plus changes to existing things: update, tagging and the
//	       AWS write actions whose verb is on writeVerbs
//	full   write, plus creating, deleting, anything that costs money, the
//	       cloud's high-risk actions, and reads that reveal secrets
//	never  permission changes, identity, billing and audit-trail changes, and
//	       the actions on neverActions that give a shell, run code or hand out
//	       credentials on existing resources (which may carry a role)
//
// Unknown labels and verbs count as full. Every key is checked again against
// the catalog when it is rendered (checkProductPolicy), so a key can only
// allow what this classification allows.

// catalogAction is one action of a product, as cmd/catgen writes it.
type catalogAction struct {
	Name          string `json:"name"`
	Access        string `json:"access"`
	Risk          string `json:"risk,omitempty"`
	Charge        string `json:"charge,omitempty"`
	ResourceLevel bool   `json:"resource_level,omitempty"`
}

type catalogService struct {
	Service  string          `json:"service"`
	Title    string          `json:"title"`
	Products []string        `json:"products,omitempty"`
	Actions  []catalogAction `json:"actions"`
}

type catalogFile struct {
	Cloud    string           `json:"cloud"`
	Source   string           `json:"source"`
	Fetched  string           `json:"fetched"`
	Services []catalogService `json:"services"`
}

// levelNever marks an action no key may allow.
const levelNever = 99

// Product is one product of a cloud that agents can request.
type Product struct {
	Provider model.ProviderType
	Service  string
	Title    string
	// Actions per level: how many catalog actions each level allows.
	Actions map[Permission]int
	// Levels the product can be requested at (a level is missing when no
	// key for it fits the cloud's policy size limit, or allows nothing new).
	Levels []Permission
}

type product struct {
	Product
	actions map[string]catalogAction // by name
	level   map[string]int           // name -> Permission.Rank() or levelNever
}

// embeddedCatalogs is filled by catalog_embed.go; tests replace it.
var embeddedCatalogs = map[model.ProviderType][]byte{}

var (
	productsOnce sync.Once
	productsBy   map[model.ProviderType]map[string]*product
	productTpls  map[string]AccessTemplate
	productsErr  error
)

func loadProducts() {
	productsBy = map[model.ProviderType]map[string]*product{}
	productTpls = map[string]AccessTemplate{}
	for _, prov := range []model.ProviderType{model.ProviderAWS, model.ProviderAliyun} {
		raw := embeddedCatalogs[prov]
		if len(raw) == 0 {
			continue
		}
		file, err := parseCatalog(raw)
		if err != nil {
			productsErr = fmt.Errorf("%s catalog: %v", prov, err)
			return
		}
		productsBy[prov] = map[string]*product{}
		for _, svc := range file.Services {
			// Hand-written types win; a service named like an identity
			// service of any cloud (AWS "ram" is Resource Access Manager,
			// which shares resources with other accounts) is never offered.
			if curatedService(prov, svc.Service) || identityServices[svc.Service] {
				continue
			}
			p := newProduct(prov, svc)
			for _, perm := range Permissions() {
				t, ok, err := buildProductTemplate(p, perm)
				if err != nil {
					productsErr = err
					return
				}
				if ok {
					p.Levels = append(p.Levels, perm)
					productTpls[t.Capability.ID] = t
				}
			}
			if len(p.Levels) > 0 {
				productsBy[prov][svc.Service] = p
			}
		}
	}
}

func products() (map[model.ProviderType]map[string]*product, map[string]AccessTemplate) {
	productsOnce.Do(loadProducts)
	if productsErr != nil {
		// The embedded catalog is part of the build; a broken one is a
		// build error, caught by the tests before it ships.
		panic(productsErr)
	}
	return productsBy, productTpls
}

// resetProducts drops the loaded catalogs (tests only).
func resetProducts() {
	productsOnce = sync.Once{}
	productsBy = nil
	productTpls = nil
	productsErr = nil
}

func parseCatalog(raw []byte) (catalogFile, error) {
	var file catalogFile
	r := io.Reader(bytes.NewReader(raw))
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return file, err
		}
		r = gz
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return file, err
	}
	// A name that cannot be an action (the clouds' metadata has a few, such
	// as "*") is dropped; surrounding spaces are trimmed: it could never be allowed one
	// by one, and a wildcard is built only from the remaining names.
	for i, svc := range file.Services {
		if !serviceRE.MatchString(svc.Service) {
			return file, fmt.Errorf("service %q has an unexpected name", svc.Service)
		}
		kept := svc.Actions[:0]
		for _, a := range svc.Actions {
			a.Name = strings.TrimSpace(a.Name)
			if actionNameRE.MatchString(a.Name) {
				kept = append(kept, a)
			}
		}
		file.Services[i].Actions = kept
	}
	return file, nil
}

var (
	serviceRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	actionNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,127}$`)
)

// curatedService reports whether a hand-written resource type already covers
// a service; the curated type wins (it is narrower and reviewed one by one).
func curatedService(prov model.ProviderType, service string) bool {
	for _, spec := range resourceSpecs {
		if spec.provider == prov && (spec.service == service || spec.resource == service) {
			return true
		}
	}
	return false
}

func newProduct(prov model.ProviderType, svc catalogService) *product {
	p := &product{
		Product: Product{Provider: prov, Service: svc.Service, Title: svc.Title, Actions: map[Permission]int{}},
		actions: map[string]catalogAction{},
		level:   map[string]int{},
	}
	if p.Title == "" {
		p.Title = svc.Service
	}
	// The clouds compare action names without regard to case, and their
	// metadata sometimes lists one action twice in different case with
	// different labels (Alibaba mq UntagResources: read; UnTagResources:
	// high-risk delete). Such names share the strictest level.
	strictest := map[string]int{}
	for _, a := range svc.Actions {
		p.actions[a.Name] = a
		lvl := classifyCatalogAction(prov, svc.Service, a)
		p.level[a.Name] = lvl
		if k := strings.ToLower(a.Name); lvl > strictest[k] {
			strictest[k] = lvl
		}
	}
	for name := range p.level {
		lvl := strictest[strings.ToLower(name)]
		p.level[name] = lvl
		for _, perm := range Permissions() {
			if lvl <= perm.Rank() {
				p.Actions[perm]++
			}
		}
	}
	return p
}

// writeVerbs are the verbs of AWS write actions that change an existing
// thing. Every other verb of an AWS write action counts as full.
var writeVerbs = map[string]bool{
	"Start": true, "Stop": true, "Reboot": true, "Restart": true, "Modify": true, "Update": true,
	"Put": true, "Set": true, "Enable": true, "Disable": true, "Associate": true, "Disassociate": true,
	"Attach": true, "Detach": true, "Tag": true, "Untag": true, "Reset": true, "Replace": true,
	"Change": true, "Upload": true, "Send": true, "Publish": true, "Invoke": true, "Execute": true,
	"Cancel": true, "Abort": true, "Retry": true, "Resume": true, "Pause": true, "Suspend": true,
	"Add": true, "Remove": true, "Apply": true, "Accept": true, "Reject": true, "Increase": true,
	"Decrease": true, "Edit": true, "Rename": true, "Refresh": true, "Acknowledge": true,
	"Confirm": true, "Complete": true, "Submit": true, "Subscribe": true, "Unsubscribe": true,
	"Activate": true, "Deactivate": true, "Assign": true, "Unassign": true,
}

// verbOf returns the leading word of an action name ("Describe" for
// DescribeInstances), or the whole name when it does not start with one.
func verbOf(name string) string {
	if m := verbRE.FindString(name); m != "" {
		return m
	}
	return name
}

var verbRE = regexp.MustCompile(`^[A-Z][a-z]*`)

// readVerbSet are the read verbs of the IAM guard (§16.3 rule 4).
var readVerbSet = map[string]bool{"Describe": true, "List": true, "Get": true, "Query": true}

// secretWordRE marks a read that may reveal a secret; such reads need full.
//
// sensitiveWordRE marks a change to credentials or roles; such changes are
// never allowed. Alibaba Cloud's catalog does not flag permission changes the
// way AWS does (IsPermissionManagement), so on Alibaba Cloud the words of a
// permission change (Policy, Acl, Grant...) are never allowed either. The
// match is on the capitalised word anywhere in the action name, and errs
// towards blocking: a harmless PutScalingPolicy on Alibaba Cloud is blocked
// along with a PutBucketPolicy.
var (
	secretWordRE       = regexp.MustCompile(`Secret|Password|Passwd|Credential|AccessKey|Token|PrivateKey|UserData|Kubeconfig|KubeConfig|ConnectionString`)
	sensitiveWordRE    = regexp.MustCompile(`AccessKey|Credential|Password|Passwd|Secret|KeyPair|Token|Login|Role|Iam|IAM|Trust|Federation`)
	aliyunPermissionRE = regexp.MustCompile(`Policy|Policies|Acl|ACL|Permission|Grant|Authoriz|Auth[A-Z]|Share`)
)

// classifyCatalogAction returns the Permission.Rank() an action needs, or
// levelNever.
func classifyCatalogAction(prov model.ProviderType, service string, a catalogAction) int {
	full := service + ":" + a.Name
	if neverServices[prov][service] || neverActions[prov][full] {
		return levelNever
	}
	if prov == model.ProviderAWS && service == "sts" {
		return levelNever
	}
	if a.Access == "permissions" {
		return levelNever
	}
	read := a.Access == "list" || a.Access == "read"
	// Alibaba Cloud leaves about 1,200 actions unlabelled; one named with
	// a read verb is a read there, as in the hand-written templates
	// (ecs:Describe*). The secret and charge checks below still apply.
	if a.Access == "unknown" && readVerbSet[verbOf(a.Name)] {
		read = true
	}
	if read {
		if secretReads[prov][full] || secretWordRE.MatchString(a.Name) {
			return PermissionFull.Rank()
		}
		if a.Charge == "paid" {
			return PermissionFull.Rank()
		}
		return PermissionRead.Rank()
	}
	// Every change below this line. Changes on read-only services and
	// changes that touch permissions or credentials are never allowed.
	if readOnlyServices[prov][service] || sensitiveWordRE.MatchString(a.Name) {
		return levelNever
	}
	if prov == model.ProviderAliyun && aliyunPermissionRE.MatchString(a.Name) {
		return levelNever
	}
	if a.Risk == "high" || a.Charge == "paid" {
		return PermissionFull.Rank()
	}
	switch a.Access {
	case "tagging", "update":
		return PermissionWrite.Rank()
	case "write":
		if prov == model.ProviderAWS && writeVerbs[verbOf(a.Name)] {
			return PermissionWrite.Rank()
		}
		return PermissionFull.Rank()
	}
	// create, delete, unknown and anything new.
	return PermissionFull.Rank()
}

// ---- keys ----

// productTemplateID is the capability ID of a product template; services
// never contain a dot, so it cannot collide with a curated resource type.
func productTemplateID(prov model.ProviderType, service string, p Permission) string {
	return accessTemplateID(prov, service, p)
}

// productResourcePattern accepts "*" or one exact resource name (ARN) of the
// product's own service.
func productResourcePattern(prov model.ProviderType, service string) string {
	prefix := `acs:` + regexp.QuoteMeta(service) + `:`
	if prov == model.ProviderAWS {
		prefix = `arn:aws:` + regexp.QuoteMeta(service) + `:`
	}
	return `^(\*|` + prefix + `[A-Za-z0-9:/._+=,@-]{1,1000})$`
}

func productNameHint(prov model.ProviderType, service string) string {
	if prov == model.ProviderAWS {
		return "* or one ARN of this product, such as arn:aws:" + service + ":REGION:ACCOUNT:TYPE/NAME"
	}
	return "* or one ARN of this product, such as acs:" + service + ":REGION:ACCOUNT:TYPE/NAME"
}

// maxPolicyLength is the longest session policy both clouds accept.
const maxPolicyLength = 2048

// sampleARNLength is the resource name length a key must still fit with.
const sampleARNLength = 253

func buildProductTemplate(p *product, perm Permission) (AccessTemplate, bool, error) {
	allowed := p.levelSet(perm.Rank())
	if len(allowed) == 0 {
		return AccessTemplate{}, false, nil
	}
	// A level that allows nothing more than the one below is not offered.
	if perm != PermissionRead && len(allowed) == len(p.levelSet(perm.Rank()-1)) {
		return AccessTemplate{}, false, nil
	}
	mainAllow, mainDeny := compressActions(p, allowed, nil)
	// At full every action but the excluded ones is allowed, so the whole
	// service with the excluded ones denied is just as narrow, and often
	// much shorter. It also allows actions the cloud adds later, which at
	// full are allowed anyway unless they are on a never-list (refreshing
	// the catalog closes that gap, as for a verb wildcard).
	if perm == PermissionFull {
		var excluded []string
		for name := range p.actions {
			if !allowed[name] {
				excluded = append(excluded, p.Service+":"+name)
			}
		}
		sort.Strings(excluded)
		if wide := []string{p.Service + ":*"}; cost(wide)+cost(excluded) < cost(mainAllow)+cost(mainDeny) {
			mainAllow, mainDeny = wide, excluded
		}
	}
	// Listing actions work only on "*": a key for one named resource still
	// needs them to find it. Only the cloud's listing actions, not other
	// reads: those stay on the named resource. A listing wildcard may not
	// cover an action the main statement allows (its Deny would be global
	// and override the main Allow), so such groups are listed one by one.
	listing := map[string]bool{}
	for name := range p.levelSet(PermissionRead.Rank()) {
		if p.actions[name].Access == "list" {
			listing[name] = true
		}
	}
	listAllow, listDeny := compressActions(p, listing, allowed)
	main := map[string]any{"Effect": "Allow", "Action": mainAllow, "Resource": "{{" + ResourceNameParam + "}}"}
	render := func(named bool) (string, error) {
		statements := []any{main}
		deny := mainDeny
		if named && len(listing) > 0 {
			statements = append(statements, map[string]any{"Effect": "Allow", "Action": listAllow, "Resource": "*"})
			deny = mergeSorted(deny, listDeny)
		}
		if len(deny) > 0 {
			statements = append(statements, map[string]any{"Effect": "Deny", "Action": deny, "Resource": "*"})
		}
		raw, err := json.Marshal(map[string]any{"Version": policyVersion(p.Provider), "Statement": statements})
		return string(raw), err
	}
	// Fit check with the mandatory deny statement and a long resource name.
	fits := func(doc string, nameLen int) bool {
		sample := strings.Replace(doc, "{{"+ResourceNameParam+"}}", strings.Repeat("x", nameLen), 1)
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(sample)) != nil {
			return false
		}
		full, err := appendDenyStatement(compact.Bytes(), DenyStatementFor(p.Provider))
		return err == nil && len(full) <= maxPolicyLength
	}
	named := true
	raw, err := render(true)
	if err != nil {
		return AccessTemplate{}, false, err
	}
	if !fits(raw, sampleARNLength) {
		// Too long for one named resource: offer the level on "*" only,
		// where the listing statement is not needed.
		named = false
		if raw, err = render(false); err != nil {
			return AccessTemplate{}, false, err
		}
		if !fits(raw, 1) {
			return AccessTemplate{}, false, nil
		}
	}
	pattern, hint := productResourcePattern(p.Provider, p.Service), productNameHint(p.Provider, p.Service)
	if !named {
		pattern, hint = `^\*$`, "* (this product's key at this level is too long to name one resource)"
	}
	risk := map[Permission]model.RiskTier{
		PermissionRead: model.RiskLow, PermissionWrite: model.RiskMedium, PermissionFull: model.RiskHigh,
	}[perm]
	id := productTemplateID(p.Provider, p.Service, perm)
	return AccessTemplate{
		Resource:   p.Service,
		Permission: perm,
		Capability: model.Capability{
			ID:             id,
			Name:           fmt.Sprintf("%s: %s", p.Title, perm),
			Description:    fmt.Sprintf("%s access to %s (CONTRACT §17.15).", perm, p.Title),
			ProviderType:   p.Provider,
			Risk:           risk,
			Access:         perm.Access(),
			PolicyTemplate: raw,
			Params: []model.CapabilityParam{{
				Name:        ResourceNameParam,
				Description: "One resource (" + hint + ") or * for all",
				Required:    true,
				Pattern:     pattern,
			}},
			DefaultTTLSeconds: 900,
			MaxTTLSeconds:     3600,
			Enabled:           true,
			Builtin:           true,
		},
	}, true, nil
}

// levelSet returns the actions allowed at a rank.
func (p *product) levelSet(rank int) map[string]bool {
	out := map[string]bool{}
	for name, lvl := range p.level {
		if lvl <= rank {
			out[name] = true
		}
	}
	return out
}

// compressActions writes the allowed set as Allow entries plus the Deny
// entries their wildcards need. Each group of actions sharing a leading verb
// is written either one by one or as "service:Verb*" with the group's other
// actions denied, whichever is shorter. A wildcard never spans more than one
// verb, so an action the cloud adds later is only allowed when it shares a
// verb whose known actions are all (but the denied ones) allowed.
//
// keep lists actions another statement of the same key allows: a group whose
// other actions include one of them is never written as a wildcard, since its
// (global) Deny would override that statement's Allow.
func compressActions(p *product, allowed, keep map[string]bool) (allow, deny []string) {
	groups := map[string][]string{}
	for name := range p.actions {
		groups[verbOf(name)] = append(groups[verbOf(name)], name)
	}
	verbs := make([]string, 0, len(groups))
	for v := range groups {
		verbs = append(verbs, v)
	}
	sort.Strings(verbs)
	prefix := p.Service + ":"
	for _, verb := range verbs {
		names := groups[verb]
		sort.Strings(names)
		var in, out []string
		clash := false
		for _, n := range names {
			switch {
			case allowed[n]:
				in = append(in, prefix+n)
			default:
				out = append(out, prefix+n)
				clash = clash || keep[n]
			}
		}
		if len(in) == 0 {
			continue
		}
		wild := prefix + verb + "*"
		wildOK := !clash && verbRE.MatchString(verb) && len(in) > 1 && verbPrefixIsGroup(p, verb)
		if wildOK && len(wild)+3+cost(out) < cost(in) {
			allow = append(allow, wild)
			deny = append(deny, out...)
		} else {
			allow = append(allow, in...)
		}
	}
	sort.Strings(allow)
	sort.Strings(deny)
	return allow, deny
}

// verbPrefixIsGroup reports whether every catalog action starting with verb
// has verb as its leading word ("Get" must not also match "Getaway*").
func verbPrefixIsGroup(p *product, verb string) bool {
	// The clouds match actions without regard to case.
	lower := strings.ToLower(verb)
	for name := range p.actions {
		if strings.HasPrefix(strings.ToLower(name), lower) && verbOf(name) != verb {
			return false
		}
	}
	return true
}

func cost(list []string) int {
	n := 0
	for _, s := range list {
		n += len(s) + 3
	}
	return n
}

func mergeSorted(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string(nil), a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// checkProductPolicy verifies a rendered product key against the catalog:
// every Allow entry names this product's actions, and every catalog action
// it matches is allowed at the template's level or denied by the document
// itself. It runs on every render, so a key can never allow more than the
// classification above.
func checkProductPolicy(t AccessTemplate, policy []byte) error {
	byProv, _ := products()
	p := byProv[t.Capability.ProviderType][t.Resource]
	if p == nil {
		return fmt.Errorf("access template %s: unknown product", t.Capability.ID)
	}
	var doc struct {
		Statement []struct {
			Effect    string          `json:"Effect"`
			Action    json.RawMessage `json:"Action"`
			Resource  json.RawMessage `json:"Resource"`
			Condition json.RawMessage `json:"Condition"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal(policy, &doc); err != nil {
		return fmt.Errorf("access template %s: %v", t.Capability.ID, err)
	}
	// Only an unconditional Deny on every resource counts as removing an
	// action; the clouds compare actions without regard to case.
	denied := map[string]bool{}
	var allows []string
	for _, st := range doc.Statement {
		actions, err := jsonStringList(st.Action)
		if err != nil {
			return fmt.Errorf("access template %s: malformed Action", t.Capability.ID)
		}
		resources, _ := jsonStringList(st.Resource)
		global := len(resources) == 1 && resources[0] == "*" && !hasJSONValue(st.Condition)
		for _, a := range actions {
			switch {
			case st.Effect == "Deny" && global:
				denied[strings.ToLower(a)] = true
			case st.Effect != "Deny":
				allows = append(allows, a)
			}
		}
	}
	prefix := strings.ToLower(p.Service + ":")
	for _, entry := range allows {
		lower := strings.ToLower(entry)
		if !strings.HasPrefix(lower, prefix) {
			return fmt.Errorf("access template %s allows %q outside product %q", t.Capability.ID, entry, p.Service)
		}
		pattern := strings.TrimPrefix(lower, prefix)
		wild := strings.HasSuffix(pattern, "*")
		stem := strings.TrimSuffix(pattern, "*")
		if strings.ContainsAny(stem, "*?") {
			return fmt.Errorf("access template %s allows %q: only one trailing wildcard is allowed", t.Capability.ID, entry)
		}
		matched := 0
		for name, lvl := range p.level {
			n := strings.ToLower(name)
			if (wild && strings.HasPrefix(n, stem)) || (!wild && n == stem) {
				matched++
				if lvl > t.Permission.Rank() && !denied[prefix+n] {
					return fmt.Errorf("access template %s (%s) allows %s:%s, which needs more", t.Capability.ID, t.Permission, p.Service, name)
				}
			}
		}
		if matched == 0 {
			return fmt.Errorf("access template %s allows %q, which matches no action of the product", t.Capability.ID, entry)
		}
	}
	return nil
}

// ---- lookups used by the server ----

// ProductTemplateByID returns a generated product template.
func productTemplateByID(id string) (AccessTemplate, bool) {
	_, tpls := products()
	t, ok := tpls[id]
	return t, ok
}

// IsProductTemplate reports whether a template was generated from a cloud
// catalog rather than written by hand.
func IsProductTemplate(t AccessTemplate) bool {
	_, ok := productTemplateByID(t.Capability.ID)
	return ok
}

// LookupProduct returns a product of a cloud.
func LookupProduct(prov model.ProviderType, service string) (Product, bool) {
	byProv, _ := products()
	p := byProv[prov][service]
	if p == nil {
		return Product{}, false
	}
	return p.Product, true
}

// SearchProducts returns the products of a cloud whose service code or title
// contains every word of query (case-insensitive), sorted by service code. An
// empty query returns every product. The hand-written resource types are not
// included; AccessResources lists them.
func SearchProducts(prov model.ProviderType, query string) []Product {
	byProv, _ := products()
	words := strings.Fields(strings.ToLower(query))
	var out []Product
	for _, p := range byProv[prov] {
		hay := strings.ToLower(p.Service + " " + p.Title)
		ok := true
		for _, w := range words {
			if !strings.Contains(hay, w) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, p.Product)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service < out[j].Service })
	return out
}

// ProductCount returns how many products of a cloud agents can request.
func ProductCount(prov model.ProviderType) int {
	byProv, _ := products()
	return len(byProv[prov])
}

// ActionLevel returns the level a catalog action needs ("read", "write",
// "full" or "never"), for the console and the tests.
func ActionLevel(prov model.ProviderType, service, name string) (string, bool) {
	byProv, _ := products()
	p := byProv[prov][service]
	if p == nil {
		return "", false
	}
	lvl, ok := p.level[name]
	if !ok {
		return "", false
	}
	for _, perm := range Permissions() {
		if lvl == perm.Rank() {
			return string(perm), true
		}
	}
	return "never", true
}

// Notable lists the actions of a product at exactly a level that a person
// approving should know about: ones that cost money or that the cloud marks
// high-risk, and reads that may reveal secrets. At most limit entries.
func Notable(prov model.ProviderType, service string, perm Permission, limit int) []string {
	byProv, _ := products()
	p := byProv[prov][service]
	if p == nil {
		return nil
	}
	var out []string
	for name, lvl := range p.level {
		if lvl != perm.Rank() {
			continue
		}
		a := p.actions[name]
		if a.Charge == "paid" || a.Risk == "high" || ((a.Access == "read" || a.Access == "list") && lvl == PermissionFull.Rank()) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
