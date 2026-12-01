package cli

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/arveykao/cloud-safeguard/internal/model"
	"github.com/arveykao/cloud-safeguard/internal/token"
)

// Agent-side commands for the §17 flow: sign-in, cloud accounts and access
// requests (CONTRACT §17.3, §17.4).

// pollSleep waits between polls; tests replace it.
var pollSleep = time.Sleep

// signInTimeout bounds how long csg login waits for a person to approve.
const signInTimeout = 10 * time.Minute

var agentNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`)

// defaultAgentName is csg-<hostname>, reduced to the allowed characters.
func defaultAgentName() string {
	host, _ := os.Hostname()
	var b strings.Builder
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			b.WriteRune(r)
		}
	}
	name := "csg-" + b.String()
	if len(name) > 64 {
		name = name[:64]
	}
	if !agentNameRE.MatchString(name) {
		return "csg-agent"
	}
	return name
}

// agentSignIn runs the agent-first sign-in and saves the agent token.
func (a *App) agentSignIn(serverURL, name, description string, jsonOut bool) error {
	name = strings.TrimSpace(name)
	if name == "" {
		name = defaultAgentName()
	}
	if !agentNameRE.MatchString(name) {
		return usagef("--name must be 2-64 characters: letters, digits, dot, dash or underscore")
	}
	a.warnIfCleartext(serverURL)
	// No token on this client: a sign-in must never send a saved token to
	// whatever server --server names.
	client := &apiClient{baseURL: serverURL, http: a.httpClient()}
	ctx := context.Background()

	var start model.AgentSignInStart
	if err := client.post(ctx, apiPrefix+"/agent-signin/start",
		model.AgentSignInStartInput{AgentName: name, Description: strings.TrimSpace(description)}, &start); err != nil {
		return err
	}
	// The device code is the agent's secret: it is never printed. What the
	// server sends for display is stripped of control characters, and a link
	// that is not on the server the user named is called out.
	link := displayString(start.VerificationURL)
	fmt.Fprintf(a.Stderr, "To sign in agent %q, open this link and approve the code:\n\n  %s\n\n  code: %s\n\n", name, link, displayString(start.UserCode))
	if !sameOriginURL(link, serverURL) {
		fmt.Fprintf(a.Stderr, "note: this link is not on %s, the server you gave. Only open it if you expected that.\n", serverURL)
	}
	fmt.Fprintf(a.Stderr, "Waiting for approval (the code expires at %s)...\n", start.ExpiresAt.Local().Format("15:04"))
	if a.afterSignInStart != nil {
		a.afterSignInStart(start)
	}

	// The server suggests the poll interval; keep it between 1 s and 60 s so
	// a server cannot stall the CLI past its own timeout.
	interval := time.Duration(start.IntervalSeconds) * time.Second
	if interval < time.Second {
		interval = time.Second
	}
	if interval > time.Minute {
		interval = time.Minute
	}
	deadline := time.Now().Add(signInTimeout)
	for {
		var res model.AgentSignInResult
		if err := client.post(ctx, apiPrefix+"/agent-signin/token", model.AgentSignInTokenInput{DeviceCode: start.DeviceCode}, &res); err != nil {
			return err
		}
		switch res.Status {
		case model.SignInApproved:
			if res.Agent == nil || token.Kind(res.Token) != "agent" {
				return operationf("the server approved the sign-in but returned no agent token")
			}
			a.noteReplacedConfig(serverURL)
			path, err := a.saveFileConfig(fileConfig{Server: serverURL, Token: res.Token, Kind: "agent"})
			if err != nil {
				return err
			}
			if jsonOut {
				return a.printJSON(map[string]any{"agent": res.Agent, "server": serverURL, "config_path": path})
			}
			fmt.Fprintf(a.Stdout, "signed in as agent %s (%s)\n", res.Agent.Name, res.Agent.ID)
			fmt.Fprintf(a.Stdout, "token saved to %s (mode 0600)\n", path)
			return nil
		case model.SignInDenied:
			return operationf("the sign-in was denied")
		case model.SignInExpired:
			return operationf("the sign-in code expired or was already used; run csg login again")
		}
		left := time.Until(deadline)
		if left <= 0 {
			return waitTimeoutf("timed out waiting for the sign-in to be approved")
		}
		pollSleep(min(interval, left))
	}
}

// runAccounts implements `csg accounts`.
func (a *App) runAccounts(args []string) error {
	fs := a.newFlagSet("accounts", `Usage: csg accounts [--json]

Lists the cloud accounts this agent may ask for: the role it inherits from its
owner, the highest permission that role allows, how far access is issued
without waiting for the owner, and how many products beyond the hand-written
resource types can be requested (csg products --type …).
`)
	cf := a.addClientFlags(fs)
	jsonOut := fs.Bool("json", false, "print JSON")
	positionals, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positionals) != 0 {
		return usagef("accounts takes no positional arguments")
	}
	client, err := a.agentClient(cf)
	if err != nil {
		return err
	}
	var list struct {
		Items []model.AgentAccount `json:"items"`
	}
	if err := client.get(context.Background(), apiPrefix+"/agent/accounts", &list); err != nil {
		return err
	}
	if *jsonOut {
		return a.printJSON(list.Items)
	}
	if len(list.Items) == 0 {
		fmt.Fprintln(a.Stdout, "no cloud accounts: ask a supervisor to give your owner a role on one")
		return nil
	}
	rows := make([][]string, 0, len(list.Items))
	for _, acct := range list.Items {
		products := "-"
		if acct.Products > 0 {
			products = fmt.Sprintf("+ %d products: csg products --type %s", acct.Products, acct.ProviderType)
		}
		rows = append(rows, []string{acct.CloudAccountID, acct.Name, string(acct.Role), acct.HighestPermission,
			acct.AutomaticUpTo, strings.Join(acct.Resources, ","), products})
	}
	writeTable(a.Stdout, []string{"CLOUD ACCOUNT", "NAME", "ROLE", "UP TO", "AUTOMATIC", "RESOURCES", "PRODUCTS"}, rows)
	return nil
}

// runProducts implements `csg products`.
func (a *App) runProducts(args []string) error {
	fs := a.newFlagSet("products", `Usage: csg products --type aws|aliyun [WORDS...]
       csg products --account CLOUD_ACCOUNT_ID [WORDS...]

Lists cloud products an agent can request by service code (for example ec2,
lambda, rds). WORDS narrow the list: every word must appear in the service
code or title. At most 50 rows; use more words when the list is truncated.
--account looks the provider type up from csg accounts.
`)
	cf := a.addClientFlags(fs)
	provType := fs.String("type", "", "aws or aliyun")
	account := fs.String("account", "", "cloud account ID: look the type up from csg accounts")
	jsonOut := fs.Bool("json", false, "print JSON")
	positionals, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	*provType = strings.ToLower(strings.TrimSpace(*provType))
	*account = strings.TrimSpace(*account)
	if (*provType == "") == (*account == "") {
		return usagef("products requires exactly one of --type or --account")
	}
	if *provType != "" && *provType != "aws" && *provType != "aliyun" {
		return usagef("--type must be aws or aliyun")
	}
	client, err := a.agentClient(cf)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *account != "" {
		var list struct {
			Items []model.AgentAccount `json:"items"`
		}
		if err := client.get(ctx, apiPrefix+"/agent/accounts", &list); err != nil {
			return err
		}
		var match *model.AgentAccount
		for i := range list.Items {
			if list.Items[i].CloudAccountID == *account {
				match = &list.Items[i]
				break
			}
		}
		if match == nil {
			return usagef("no cloud account %q among yours (see csg accounts)", *account)
		}
		*provType = string(match.ProviderType)
	}
	q := strings.Join(positionals, " ")
	path := apiPrefix + "/agent/products?provider_type=" + url.QueryEscape(*provType)
	if q != "" {
		path += "&q=" + url.QueryEscape(q)
	}
	var list struct {
		Items []model.AgentProduct `json:"items"`
		Total int                  `json:"total"`
	}
	if err := client.get(ctx, path, &list); err != nil {
		return err
	}
	if *jsonOut {
		return a.printJSON(list)
	}
	if len(list.Items) == 0 {
		fmt.Fprintln(a.Stdout, "no products match")
		return nil
	}
	rows := make([][]string, 0, len(list.Items))
	for _, p := range list.Items {
		rows = append(rows, []string{p.Service, strings.Join(p.Levels, ","), p.Title})
	}
	writeTable(a.Stdout, []string{"SERVICE", "LEVELS", "TITLE"}, rows)
	if list.Total > len(list.Items) {
		fmt.Fprintf(a.Stdout, "%d of %d; narrow it with more words\n", len(list.Items), list.Total)
	}
	return nil
}

// accessFlags are the five fields of an access request plus a reason.
type accessFlags struct {
	account, resource, permission, ttl, name, reason, lifetime *string
}

func addAccessFlags(fs *flagSet) accessFlags {
	return accessFlags{
		account:    fs.String("account", "", "cloud account ID (required)"),
		resource:   fs.String("resource", "", "resource type (ecs, dns, oss, s3) or a product service code from csg products (required)"),
		permission: fs.String("permission", "", "read, write or full (required)"),
		ttl:        fs.String("ttl", "", "validity period, e.g. 15m (required)"),
		name:       fs.String("name", "", "one resource or ARN; for a product omit for all, or give one ARN of that product"),
		reason:     fs.String("reason", "", "shown to your owner; required for write and full"),
		lifetime:   fs.String("max-lifetime", "", "how long the credential may be refreshed, e.g. 24h (default 8h)"),
	}
}

func (f accessFlags) input() (model.AccessRequestInput, error) {
	in := model.AccessRequestInput{
		CloudAccountID: strings.TrimSpace(*f.account),
		Resource:       strings.TrimSpace(*f.resource),
		Permission:     strings.ToLower(strings.TrimSpace(*f.permission)),
		ResourceName:   strings.TrimSpace(*f.name),
		Reason:         strings.TrimSpace(*f.reason),
	}
	if in.CloudAccountID == "" || in.Resource == "" || in.Permission == "" || strings.TrimSpace(*f.ttl) == "" {
		return in, usagef("--account, --resource, --permission and --ttl are required")
	}
	ttl, err := parseDurationSeconds(*f.ttl)
	if err != nil {
		return in, usagef("--ttl: %v", err)
	}
	in.TTLSeconds = ttl
	if in.MaxLifetimeSeconds, err = parseOptionalDurationSeconds(*f.lifetime); err != nil {
		return in, usagef("--max-lifetime: %v", err)
	}
	return in, nil
}

// runAccess implements `csg access request|status`.
func (a *App) runAccess(args []string) error {
	if len(args) == 0 {
		return usagef("usage: csg access request|status|refresh|long-lived ...")
	}
	switch args[0] {
	case "request":
		return a.runAccessRequest(args[1:])
	case "status":
		return a.runAccessStatus(args[1:])
	case "refresh":
		return a.runAccessRefresh(args[1:])
	case "long-lived":
		return a.runAccessLongLived(args[1:])
	}
	return usagef("unknown access subcommand %q (request, status, refresh, long-lived)", args[0])
}

func (a *App) runAccessLongLived(args []string) error {
	fs := a.newFlagSet("access long-lived", `Usage: csg access long-lived --account ID --resource R --permission P --reason TEXT [--name NAME] [--json]

Asks for a long-lived key (a cloud user with an access key that does not
expire). Only if your owner is allowed by a supervisor. You get a console link,
never the key: your owner opens it, checks it and creates the key.
`)
	cf := a.addClientFlags(fs)
	account := fs.String("account", "", "cloud account ID (required)")
	resource := fs.String("resource", "", "resource type (required)")
	permission := fs.String("permission", "", "read, write or full (required)")
	name := fs.String("name", "", "one resource; default all of that type")
	reason := fs.String("reason", "", "what the key is for (required)")
	jsonOut := fs.Bool("json", false, "print JSON")
	positionals, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positionals) != 0 || strings.TrimSpace(*account) == "" || strings.TrimSpace(*resource) == "" ||
		strings.TrimSpace(*permission) == "" || strings.TrimSpace(*reason) == "" {
		return usagef("--account, --resource, --permission and --reason are required")
	}
	client, err := a.agentClient(cf)
	if err != nil {
		return err
	}
	var out model.LongLivedRequestResult
	if err := client.post(context.Background(), apiPrefix+"/agent/long-lived", model.LongLivedRequestInput{
		CloudAccountID: strings.TrimSpace(*account), Resource: strings.TrimSpace(*resource),
		Permission: strings.ToLower(strings.TrimSpace(*permission)), ResourceName: strings.TrimSpace(*name), Reason: strings.TrimSpace(*reason),
	}, &out); err != nil {
		return err
	}
	if *jsonOut {
		return a.printJSON(out)
	}
	fmt.Fprintf(a.Stdout, "request:  %s\nlink:     %s\nexpires:  %s\nnext:     your owner opens the link in the console and creates the key; it is shown only to them\n",
		displayString(out.ID), displayString(out.Link), out.ExpiresAt.Local().Format(time.RFC3339))
	return nil
}

func (a *App) runAccessRefresh(args []string) error {
	fs := a.newFlagSet("access refresh", `Usage: csg access refresh ID [--json]

Has a new key issued under an active request, within its refresh window. The
earlier key keeps working until its own expiry. Fetch the new one with
csg credential --lease ID --export.
`)
	cf := a.addClientFlags(fs)
	jsonOut := fs.Bool("json", false, "print JSON")
	positionals, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return usagef("access refresh takes one request ID")
	}
	client, err := a.agentClient(cf)
	if err != nil {
		return err
	}
	var req model.AccessRequest
	if err := client.post(context.Background(), apiPrefix+"/agent/access-requests/"+pathEscape(positionals[0])+"/refresh", nil, &req); err != nil {
		return err
	}
	return a.emitAccess(req, *jsonOut)
}

func (a *App) runAccessRequest(args []string) error {
	fs := a.newFlagSet("access request", `Usage: csg access request --account ID --resource R --permission P --ttl DUR
                          [--name NAME] [--reason TEXT] [--max-lifetime DUR] [--wait DUR] [--json]

Asks for short-lived access. Read access is usually issued at once; write and
full may wait for your owner to approve in the console (--wait polls). Fetch
the credential with csg credential --lease <request id> --export.

Each key lasts --ttl. Until --max-lifetime (8h unless you say) you may get new
keys under the same request with csg access refresh; your owner approves the
whole window. Ask only for what the task needs: for a short task, set
--max-lifetime to the --ttl.
`)
	cf := a.addClientFlags(fs)
	af := addAccessFlags(fs)
	wait := fs.String("wait", "", "wait up to DUR for your owner's decision")
	jsonOut := fs.Bool("json", false, "print JSON")
	positionals, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positionals) != 0 {
		return usagef("access request takes no positional arguments")
	}
	in, err := af.input()
	if err != nil {
		return err
	}
	waitSeconds, err := parseOptionalDurationSeconds(*wait)
	if err != nil {
		return usagef("--wait: %v", err)
	}
	client, err := a.agentClient(cf)
	if err != nil {
		return err
	}
	ctx := context.Background()
	var req model.AccessRequest
	if err := client.post(ctx, apiPrefix+"/agent/access-requests", in, &req); err != nil {
		return err
	}
	if waitSeconds > 0 {
		if req.Status == model.LeasePending {
			a.announceWait("csg access request", client, req, time.Duration(waitSeconds)*time.Second)
		}
		req, err = a.waitForAccess(ctx, client, req, time.Duration(waitSeconds)*time.Second)
		if err != nil {
			a.printAccess(req, *jsonOut)
			return err
		}
	}
	return a.emitAccess(req, *jsonOut)
}

func (a *App) runAccessStatus(args []string) error {
	fs := a.newFlagSet("access status", "Usage: csg access status ID [--json]\n")
	cf := a.addClientFlags(fs)
	jsonOut := fs.Bool("json", false, "print JSON")
	positionals, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return usagef("access status takes one request ID")
	}
	client, err := a.agentClient(cf)
	if err != nil {
		return err
	}
	var req model.AccessRequest
	if err := client.get(context.Background(), apiPrefix+"/agent/access-requests/"+pathEscape(positionals[0]), &req); err != nil {
		return err
	}
	return a.emitAccess(req, *jsonOut)
}

// announceWait tells, before polling starts, which request waits, where the
// owner approves it and until when the CLI waits, so an agent can pass it on
// to the person (issue 8). It goes to stderr: stdout stays the result.
func (a *App) announceWait(who string, client *apiClient, req model.AccessRequest, wait time.Duration) {
	fmt.Fprintf(a.Stderr, "%s: request %s (%s) waits for your owner's approval in the console:\n  %s/inbox\nWaiting until %s; check it from another shell with csg access status %s\n",
		who, displayString(req.ID), formatAccessLabel(req.Permission, req.Resource, req.ResourceName),
		strings.TrimRight(displayString(client.baseURL), "/"), time.Now().Add(wait).Local().Format("15:04"), displayString(req.ID))
}

// waitForAccess polls a pending request until the owner decides or timeout.
func (a *App) waitForAccess(ctx context.Context, client *apiClient, req model.AccessRequest, timeout time.Duration) (model.AccessRequest, error) {
	deadline := time.Now().Add(timeout)
	for req.Status == model.LeasePending {
		if !time.Now().Before(deadline) {
			return req, waitTimeoutf("timed out after %s waiting for your owner to approve request %s", timeout, req.ID)
		}
		pollSleep(pollInterval)
		var updated model.AccessRequest
		if err := client.get(ctx, apiPrefix+"/agent/access-requests/"+pathEscape(req.ID), &updated); err != nil {
			return req, err
		}
		req = updated
	}
	return req, nil
}

func (a *App) printAccess(req model.AccessRequest, jsonOut bool) {
	if jsonOut {
		_ = a.printJSON(req)
		return
	}
	fmt.Fprintf(a.Stdout, "request:    %s\n", req.ID)
	fmt.Fprintf(a.Stdout, "status:     %s\n", req.Status)
	fmt.Fprintf(a.Stdout, "access:     %s on %s\n", formatAccessLabel(req.Permission, req.Resource, req.ResourceName), req.CloudAccountID)
	switch req.Status {
	case model.LeasePending, model.LeaseActive:
		fmt.Fprintf(a.Stdout, "valid for:  %s\n", formatSeconds(req.TTLSeconds))
	}
	if req.ExpiresAt != nil {
		fmt.Fprintf(a.Stdout, "expires:    %s\n", req.ExpiresAt.Local().Format(time.RFC3339))
	}
	if req.RefreshUntil != nil {
		fmt.Fprintf(a.Stdout, "refreshable until: %s (csg access refresh %s)\n", req.RefreshUntil.Local().Format(time.RFC3339), displayString(req.ID))
	}
	switch req.Status {
	case model.LeasePending:
		fmt.Fprintln(a.Stdout, "next:       your owner approves it in the console; check with csg access status "+req.ID)
	case model.LeaseActive:
		// Only a well-formed ID goes into a command the user is told to run.
		if leaseIDRE.MatchString(req.ID) {
			fmt.Fprintln(a.Stdout, "next:       eval \"$(csg credential --lease "+req.ID+" --export)\"")
		}
	case model.LeaseDenied:
		fmt.Fprintf(a.Stdout, "reason:     %s\n", req.DeniedReason)
	}
}

// emitAccess prints a request and maps denied/failed to exit 1.
func (a *App) emitAccess(req model.AccessRequest, jsonOut bool) error {
	a.printAccess(req, jsonOut)
	switch req.Status {
	case model.LeaseDenied:
		return silentExit(ExitOperationErr)
	case model.LeaseFailed:
		return operationf("request %s failed: %s", req.ID, req.FailureReason)
	}
	return nil
}

// execWithAccess is `csg exec --account ...`: ask for access, wait, run the
// command with the credential environment, then revoke unless keep.
func (a *App) execWithAccess(client *apiClient, in model.AccessRequestInput, wait time.Duration, keep bool, cmdArgs []string) error {
	ctx := context.Background()
	var req model.AccessRequest
	if err := client.post(ctx, apiPrefix+"/agent/access-requests", in, &req); err != nil {
		return err
	}
	if req.Status == model.LeasePending {
		a.announceWait("csg exec", client, req, wait)
		var err error
		if req, err = a.waitForAccess(ctx, client, req, wait); err != nil {
			// The command will not run: do not leave the request behind.
			a.revokeAfterExec(client, req.ID, "csg exec gave up waiting")
			return err
		}
	}
	if req.Status != model.LeaseActive {
		if req.DeniedReason == "" {
			if req.Status == model.LeaseExpired {
				return operationf("request %s expired before your owner approved it; ask again when they can approve it", req.ID)
			}
			return operationf("request %s is %s", req.ID, req.Status)
		}
		return operationf("request %s is %s: %s", req.ID, req.Status, req.DeniedReason)
	}
	envelope, err := a.fetchForExec(client, req.ID)
	if err != nil {
		return err
	}
	return a.runWithCredential(client, req.ID, in.Permission+" "+in.Resource, envelope, keep, cmdArgs)
}

// displayString removes control characters (ANSI and OSC escapes among
// them) from a server-provided string before it is shown in a terminal.
func displayString(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == utf8.RuneError {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// sameOriginURL reports whether link has the same scheme and host as server.
func sameOriginURL(link, server string) bool {
	l, err1 := url.Parse(link)
	s, err2 := url.Parse(server)
	return err1 == nil && err2 == nil && l.Scheme == s.Scheme && strings.EqualFold(l.Host, s.Host)
}

// warnIfCleartext warns when tokens would travel unencrypted to another host.
func (a *App) warnIfCleartext(server string) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "http" {
		return
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return
	}
	fmt.Fprintf(a.Stderr, "warning: %s is not https; the token and sign-in codes travel unencrypted\n", server)
}

// noteReplacedConfig says so when a sign-in replaces a saved token that is
// not an agent token or is for another server.
func (a *App) noteReplacedConfig(server string) {
	old := a.loadFileConfig()
	if old.Token == "" {
		return
	}
	if token.Kind(old.Token) != "agent" || normalizeServer(old.Server) != server {
		fmt.Fprintf(a.Stderr, "note: replacing the token saved for %s\n", old.Server)
	}
}
