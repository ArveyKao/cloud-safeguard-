package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arveykao/cloud-safeguard/internal/model"
	"github.com/arveykao/cloud-safeguard/internal/provider"
	"github.com/arveykao/cloud-safeguard/internal/store"
)

const demoAccountID = "1234567890123456"

// accessEnv is a demo environment with a supervisor and one person ("mei")
// who owns an agent and holds the given role on the demo cloud account.
type accessEnv struct {
	*testEnv
	sup   *personClient
	mei   *personClient
	agent model.Agent
	token string
}

func newAccessEnv(t *testing.T, role model.Role) *accessEnv {
	t.Helper()
	env := newTestEnv(t, true)
	sup := env.supervisorClient()
	mei := env.addPerson(sup, "mei", false)
	a := &accessEnv{testEnv: env, sup: sup, mei: mei}
	if role != "" {
		a.bind(mei, role)
	}
	a.agent, a.token = env.signInAgent(mei, "mei-agent")
	return a
}

func (a *accessEnv) bind(p *personClient, role model.Role) {
	a.t.Helper()
	rec := a.sup.do(http.MethodPut, "/api/v1/supervisor/accounts/"+a.providerID+"/people/"+p.person.ID, model.PutBindingInput{Role: role})
	requireStatus(a.t, rec, http.StatusOK)
}

func (a *accessEnv) unbind(p *personClient) {
	a.t.Helper()
	requireStatus(a.t, a.sup.do(http.MethodDelete, "/api/v1/supervisor/accounts/"+a.providerID+"/people/"+p.person.ID, nil), http.StatusOK)
}

func accessInput(resource, permission string) model.AccessRequestInput {
	in := model.AccessRequestInput{CloudAccountID: demoAccountID, Resource: resource, Permission: permission, TTLSeconds: 600}
	if permission != "read" {
		in.Reason = "restart after the nginx config change"
	}
	return in
}

func (a *accessEnv) requestRaw(token string, in any) *httptest.ResponseRecorder {
	a.t.Helper()
	return a.do(http.MethodPost, "/api/v1/agent/access-requests", token, in)
}

func (a *accessEnv) request(in model.AccessRequestInput) model.AccessRequest {
	a.t.Helper()
	rec := a.requestRaw(a.token, in)
	requireStatus(a.t, rec, http.StatusCreated)
	return decodeEnvelope[model.AccessRequest](a.t, rec)
}

func (a *accessEnv) status(id string) model.LeaseStatus {
	a.t.Helper()
	lease, err := a.srv.db.GetLease(context.Background(), id)
	if err != nil {
		a.t.Fatal(err)
	}
	return lease.Status
}

func (a *accessEnv) credential(id string) *httptest.ResponseRecorder {
	return a.do(http.MethodPost, "/api/v1/agent/leases/"+id+"/credential", a.token, nil)
}

func (a *accessEnv) approve(p *personClient, id string) *httptest.ResponseRecorder {
	return p.do(http.MethodPost, "/api/v1/me/requests/"+id+"/approve", nil)
}

func (a *accessEnv) leaseCount() int {
	a.t.Helper()
	leases, err := a.srv.db.ListAllLeases(context.Background(), store.LeaseFilter{})
	if err != nil {
		a.t.Fatal(err)
	}
	return len(leases)
}

func TestReadRequestIsIssuedAtOnceAndExpires(t *testing.T) {
	a := newAccessEnv(t, model.RoleGuest)
	req := a.request(accessInput("ecs", "read"))
	if req.Status != model.LeaseActive || req.Permission != "read" || req.Resource != "ecs" ||
		req.CloudAccountID != demoAccountID || req.OwnerID != a.mei.person.ID || req.ResourceName != "" ||
		req.ExpiresAt == nil || !req.ExpiresAt.Equal(a.clock.Now().Add(600*time.Second)) {
		t.Fatalf("unexpected request: %+v", req)
	}
	mint := a.minter.lastRequest(t)
	policy := string(mint.PolicyJSON)
	if mint.DurationSeconds != 600 || !strings.Contains(policy, `"ecs:Describe*"`) || !strings.Contains(policy, `"ram:*"`) ||
		strings.Contains(policy, "StartInstance") || !strings.Contains(policy, "instance/*") {
		t.Fatalf("minted with ttl %d and policy %s", mint.DurationSeconds, policy)
	}
	requireStatus(t, a.credential(req.ID), http.StatusOK)

	// The deadline: issue time + validity period.
	a.clock.Advance(599 * time.Second)
	a.srv.sweepOnce(context.Background())
	requireStatus(t, a.credential(req.ID), http.StatusOK)
	a.clock.Advance(2 * time.Second)
	if rec := a.credential(req.ID); rec.Code == http.StatusOK {
		t.Fatal("credential handed out after its deadline")
	}
	a.srv.sweepOnce(context.Background())
	if got := a.status(req.ID); got != model.LeaseExpired {
		t.Fatalf("status after deadline = %s", got)
	}
	if _, err := a.srv.db.GetLeaseCredential(context.Background(), req.ID); err == nil {
		t.Fatal("stored credential not erased at the deadline")
	}

	// The agent can read its own request, and the event names the owner.
	rec := a.do(http.MethodGet, "/api/v1/agent/access-requests/"+req.ID, a.token, nil)
	requireStatus(t, rec, http.StatusOK)
	events := a.listAudit("lease.requested")
	if len(events) == 0 || events[0].Metadata["owner_id"] != a.mei.person.ID {
		t.Fatalf("request event does not name the owner: %+v", events)
	}
}

func TestRequestAboveOwnersRoleIsDeniedAtOnce(t *testing.T) {
	for _, tc := range []struct {
		role       model.Role
		permission string
	}{{model.RoleGuest, "write"}, {model.RoleGuest, "full"}, {model.RoleMember, "full"}} {
		t.Run(string(tc.role)+" asks "+tc.permission, func(t *testing.T) {
			a := newAccessEnv(t, tc.role)
			req := a.request(accessInput("ecs", tc.permission))
			if req.Status != model.LeaseDenied || !strings.Contains(req.DeniedReason, "does not permit") {
				t.Fatalf("request = %+v", req)
			}
			if a.minter.requestCount() != 0 {
				t.Fatal("a credential was minted")
			}
			// It never reaches approval.
			rec := a.mei.do(http.MethodGet, "/api/v1/me/requests?status=pending", nil)
			if list := decodeEnvelope[listData[model.AccessRequest]](t, rec); list.Total != 0 {
				t.Fatalf("denied request is waiting for approval: %+v", list)
			}
			requireStatus(t, a.approve(a.mei, req.ID), http.StatusConflict)
			if a.minter.requestCount() != 0 || a.status(req.ID) != model.LeaseDenied {
				t.Fatal("a denied request was approved")
			}
		})
	}
}

func TestWriteAndFullWaitForTheOwner(t *testing.T) {
	for _, tc := range []struct {
		role       model.Role
		permission string
		action     string
	}{{model.RoleMember, "write", "ecs:StartInstance"}, {model.RoleAdministrator, "write", "ecs:StartInstance"},
		{model.RoleAdministrator, "full", "ecs:DeleteInstance"}} {
		t.Run(string(tc.role)+" asks "+tc.permission, func(t *testing.T) {
			a := newAccessEnv(t, tc.role)
			jun := a.addPerson(a.sup, "jun", false)
			a.bind(jun, model.RoleAdministrator)
			a.bind(a.sup, model.RoleAdministrator)

			in := accessInput("ecs", tc.permission)
			in.ResourceName = "i-2ze0demo001"
			req := a.request(in)
			if req.Status != model.LeasePending || a.minter.requestCount() != 0 {
				t.Fatalf("request = %+v, mints = %d", req, a.minter.requestCount())
			}
			requireErrorCode(t, a.credential(req.ID), http.StatusConflict, model.ErrCodeLeaseNotActive)

			rec := a.mei.do(http.MethodGet, "/api/v1/me/requests?status=pending", nil)
			list := decodeEnvelope[listData[model.AccessRequest]](t, rec)
			if list.Total != 1 || list.Items[0].ID != req.ID || list.Items[0].ResourceName != "i-2ze0demo001" ||
				list.Items[0].Reason != in.Reason || list.Items[0].TTLSeconds != 600 {
				t.Fatalf("owner's inbox = %+v", list)
			}

			// Nobody but the owner approves: not another administrator of
			// the account and not a supervisor, who has no approve route.
			for name, rec := range map[string]*httptest.ResponseRecorder{
				"other administrator": a.approve(jun, req.ID),
				"supervisor":          a.approve(a.sup, req.ID),
				"other person deny":   jun.do(http.MethodPost, "/api/v1/me/requests/"+req.ID+"/deny", nil),
				"other person revoke": jun.do(http.MethodPost, "/api/v1/me/requests/"+req.ID+"/revoke", nil),
			} {
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s: status %d", name, rec.Code)
				}
			}
			requireStatus(t, a.sup.do(http.MethodPost, "/api/v1/supervisor/leases/"+req.ID+"/approve", nil), http.StatusNotFound)
			if rec := jun.do(http.MethodGet, "/api/v1/me/requests", nil); decodeEnvelope[listData[model.AccessRequest]](t, rec).Total != 0 {
				t.Error("another person sees the request")
			}
			if a.status(req.ID) != model.LeasePending || a.minter.requestCount() != 0 {
				t.Fatal("someone other than the owner approved or changed the request")
			}

			rec = a.approve(a.mei, req.ID)
			requireStatus(t, rec, http.StatusOK)
			approved := decodeEnvelope[model.AccessRequest](t, rec)
			if approved.Status != model.LeaseActive || approved.ApprovedBy != "owner:"+a.mei.person.ID ||
				approved.ExpiresAt == nil || !approved.ExpiresAt.Equal(a.clock.Now().Add(600*time.Second)) {
				t.Fatalf("approved = %+v", approved)
			}
			policy := string(a.minter.lastRequest(t).PolicyJSON)
			if !strings.Contains(policy, `"`+tc.action+`"`) || !strings.Contains(policy, "instance/i-2ze0demo001") ||
				!strings.Contains(policy, `"ram:*"`) {
				t.Fatalf("policy = %s", policy)
			}
			requireOnlyListingBeyond(t, policy, "acs:ecs:*:*:instance/i-2ze0demo001")
			if tc.permission == "write" && strings.Contains(policy, "DeleteInstance") {
				t.Fatalf("write policy allows deleting: %s", policy)
			}
			requireStatus(t, a.credential(req.ID), http.StatusOK)
			requireStatus(t, a.approve(a.mei, req.ID), http.StatusConflict) // only once
			if a.minter.requestCount() != 1 {
				t.Fatalf("minted %d times", a.minter.requestCount())
			}
			events := a.listAudit("lease.approved")
			if len(events) != 1 || events[0].ActorType != "person" || events[0].ActorID != a.mei.person.ID ||
				events[0].Metadata["agent_id"] != a.agent.ID {
				t.Fatalf("approval audit = %+v", events)
			}
			a.verifyAudit()
		})
	}
}

func TestAccessRequestValidation(t *testing.T) {
	a := newAccessEnv(t, model.RoleAdministrator)
	before := a.leaseCount()
	bad := map[string]func(*model.AccessRequestInput){
		"no account":           func(in *model.AccessRequestInput) { in.CloudAccountID = "" },
		"no resource":          func(in *model.AccessRequestInput) { in.Resource = "" },
		"unknown resource":     func(in *model.AccessRequestInput) { in.Resource = "ram" },
		"no permission":        func(in *model.AccessRequestInput) { in.Permission = "" },
		"admin permission":     func(in *model.AccessRequestInput) { in.Permission = "admin" },
		"action as resource":   func(in *model.AccessRequestInput) { in.Resource = "ecs:*" },
		"no validity period":   func(in *model.AccessRequestInput) { in.TTLSeconds = 0 },
		"negative period":      func(in *model.AccessRequestInput) { in.TTLSeconds = -5 },
		"below the minimum":    func(in *model.AccessRequestInput) { in.TTLSeconds = provider.MockMinDuration - 1 },
		"above the maximum":    func(in *model.AccessRequestInput) { in.TTLSeconds = 3601 },
		"write with no reason": func(in *model.AccessRequestInput) { in.Reason = "  " },
		"bad resource name":    func(in *model.AccessRequestInput) { in.ResourceName = `i-1","Action":"*` },
		"wildcard name":        func(in *model.AccessRequestInput) { in.ResourceName = "*" },
		"partial wildcard":     func(in *model.AccessRequestInput) { in.ResourceName = "i-*" },
		"long reason":          func(in *model.AccessRequestInput) { in.Reason = strings.Repeat("x", 501) },
	}
	for name, mutate := range bad {
		in := accessInput("ecs", "write")
		mutate(&in)
		if rec := a.requestRaw(a.token, in); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d (%s)", name, rec.Code, rec.Body.String())
		}
	}
	// A read needs no reason; a missing ttl_seconds field is refused.
	rec := a.requestRaw(a.token, map[string]any{"cloud_account_id": demoAccountID, "resource": "ecs", "permission": "read"})
	requireStatus(t, rec, http.StatusBadRequest)
	if a.leaseCount() != before || a.minter.requestCount() != 0 {
		t.Fatal("a malformed request left a record or minted")
	}

	// An unknown account and one the owner has no role on look the same.
	a.unbind(a.mei)
	unbound := a.requestRaw(a.token, accessInput("ecs", "read"))
	in := accessInput("ecs", "read")
	in.CloudAccountID = "9999999999999999"
	unknown := a.requestRaw(a.token, in)
	requireErrorCode(t, unbound, http.StatusForbidden, model.ErrCodeForbidden)
	requireErrorCode(t, unknown, http.StatusForbidden, model.ErrCodeForbidden)
	if strings.Replace(unknown.Body.String(), "9999999999999999", demoAccountID, 1) != unbound.Body.String() {
		t.Fatalf("responses differ:\n%s\n%s", unbound.Body.String(), unknown.Body.String())
	}

	requireStatus(t, a.requestRaw("", accessInput("ecs", "read")), http.StatusUnauthorized)
	if a.leaseCount() != before {
		t.Fatal("a refused request left a record")
	}
}

func TestLoweringOrRemovingARoleRevokesAtOnce(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	read := a.request(accessInput("ecs", "read"))
	write := a.request(accessInput("dns", "write"))
	requireStatus(t, a.approve(a.mei, write.ID), http.StatusOK)
	pending := a.request(accessInput("ecs", "write"))
	if a.status(read.ID) != model.LeaseActive || a.status(write.ID) != model.LeaseActive || a.status(pending.ID) != model.LeasePending {
		t.Fatal("setup failed")
	}

	// member -> guest: write access goes, read stays.
	a.bind(a.mei, model.RoleGuest)
	if a.status(write.ID) != model.LeaseRevoked || a.status(pending.ID) != model.LeaseRevoked || a.status(read.ID) != model.LeaseActive {
		t.Fatalf("after lowering: read=%s write=%s pending=%s", a.status(read.ID), a.status(write.ID), a.status(pending.ID))
	}
	if rec := a.credential(write.ID); rec.Code == http.StatusOK {
		t.Fatal("write credential still handed out")
	}
	requireStatus(t, a.credential(read.ID), http.StatusOK)
	requireStatus(t, a.approve(a.mei, pending.ID), http.StatusConflict)
	if events := a.listAudit("binding.agent_leases_revoked"); len(events) != 1 {
		t.Fatalf("revocation not audited: %+v", events)
	}

	// Raising a role revokes nothing.
	a.bind(a.mei, model.RoleAdministrator)
	if a.status(read.ID) != model.LeaseActive {
		t.Fatal("raising a role revoked a lease")
	}

	// Removing the binding ends everything on that account.
	a.unbind(a.mei)
	if a.status(read.ID) != model.LeaseRevoked {
		t.Fatalf("after removal: read=%s", a.status(read.ID))
	}
	if rec := a.credential(read.ID); rec.Code == http.StatusOK {
		t.Fatal("credential handed out after the role was removed")
	}
}

// The owner's role is read again at approval and at every credential fetch,
// even if no revocation sweep ran (here the binding changes behind the
// API's back).
func TestRoleIsRecheckedAtApprovalAndFetch(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	ctx := context.Background()
	setRole := func(role model.Role) {
		t.Helper()
		now := a.clock.Now()
		if err := a.srv.db.PutBinding(ctx, model.RoleBinding{PersonID: a.mei.person.ID, ProviderID: a.providerID, Role: role, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	read := a.request(accessInput("ecs", "read"))
	pending := a.request(accessInput("ecs", "write"))

	setRole(model.RoleGuest)
	requireStatus(t, a.approve(a.mei, pending.ID), http.StatusConflict)
	if a.minter.requestCount() != 1 || a.status(pending.ID) == model.LeaseActive {
		t.Fatal("approval minted after the role was lowered")
	}
	requireStatus(t, a.credential(read.ID), http.StatusOK)

	if err := a.srv.db.DeleteBinding(ctx, a.mei.person.ID, a.providerID); err != nil {
		t.Fatal(err)
	}
	if rec := a.credential(read.ID); rec.Code == http.StatusOK {
		t.Fatal("credential handed out with no role on the account")
	}
}

// A role lowered while the credential is being minted: the lease must not
// become active.
func TestRoleLoweredDuringIssuance(t *testing.T) {
	for _, auto := range []bool{true, false} {
		a := newAccessEnv(t, model.RoleMember)
		lower := func(provider.MintRequest) {
			now := a.clock.Now()
			role := model.RoleGuest
			if auto { // a read survives guest; remove the role entirely
				if err := a.srv.db.DeleteBinding(context.Background(), a.mei.person.ID, a.providerID); err != nil {
					t.Error(err)
				}
				return
			}
			if err := a.srv.db.PutBinding(context.Background(), model.RoleBinding{PersonID: a.mei.person.ID, ProviderID: a.providerID, Role: role, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Error(err)
			}
		}
		var id string
		if auto {
			a.minter.onMint = lower
			rec := a.requestRaw(a.token, accessInput("ecs", "read"))
			requireStatus(t, rec, http.StatusConflict)
			leases, _ := a.srv.db.ListAllLeases(context.Background(), store.LeaseFilter{AgentID: a.agent.ID})
			id = leases[0].ID
		} else {
			req := a.request(accessInput("ecs", "write"))
			id = req.ID
			a.minter.onMint = lower
			requireStatus(t, a.approve(a.mei, id), http.StatusConflict)
		}
		if a.minter.requestCount() != 1 {
			t.Fatalf("auto=%v: mint was not reached", auto)
		}
		if got := a.status(id); got == model.LeaseActive || got == model.LeasePending {
			t.Fatalf("auto=%v: status %s after the role was lowered mid-issuance", auto, got)
		}
		if _, err := a.srv.db.GetLeaseCredential(context.Background(), id); err == nil {
			t.Fatalf("auto=%v: a credential stayed stored", auto)
		}
	}
}

func TestOwnerDeniesAndRevokes(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	first := a.request(accessInput("ecs", "write"))
	rec := a.mei.do(http.MethodPost, "/api/v1/me/requests/"+first.ID+"/deny", model.DenyRequestInput{Reason: "not now"})
	requireStatus(t, rec, http.StatusOK)
	if got := decodeEnvelope[model.AccessRequest](t, rec); got.Status != model.LeaseDenied || got.DeniedReason != "not now" {
		t.Fatalf("denied = %+v", got)
	}
	requireStatus(t, a.approve(a.mei, first.ID), http.StatusConflict)
	requireStatus(t, a.mei.do(http.MethodPost, "/api/v1/me/requests/"+first.ID+"/deny", nil), http.StatusConflict)
	if a.minter.requestCount() != 0 {
		t.Fatal("a denied request minted")
	}

	second := a.request(accessInput("ecs", "write"))
	requireStatus(t, a.approve(a.mei, second.ID), http.StatusOK)
	requireStatus(t, a.credential(second.ID), http.StatusOK)
	requireStatus(t, a.mei.do(http.MethodPost, "/api/v1/me/requests/"+second.ID+"/revoke", nil), http.StatusOK)
	if rec := a.credential(second.ID); rec.Code == http.StatusOK || a.status(second.ID) != model.LeaseRevoked {
		t.Fatal("credential usable after the owner revoked it")
	}

	// A pending request expires if nobody decides.
	third := a.request(accessInput("ecs", "write"))
	a.clock.Advance(time.Duration(model.DefaultPolicySettings().PendingTimeoutSeconds+1) * time.Second)
	requireStatus(t, a.approve(a.mei, third.ID), http.StatusConflict)
	if a.status(third.ID) != model.LeaseExpired {
		t.Fatalf("stale request status = %s", a.status(third.ID))
	}

	// Session-only routes: an agent token is not a session, and writes need
	// the CSRF token.
	fourth := a.request(accessInput("ecs", "write"))
	requireStatus(t, a.do(http.MethodPost, "/api/v1/me/requests/"+fourth.ID+"/approve", a.token, nil), http.StatusUnauthorized)
	requireStatus(t, a.request2(a.mei, fourth.ID), http.StatusForbidden)
	if a.status(fourth.ID) != model.LeasePending {
		t.Fatal("request approved without a valid session and CSRF token")
	}
}

// request2 posts an approval with the session cookie but no CSRF token.
func (a *accessEnv) request2(p *personClient, id string) *httptest.ResponseRecorder {
	return a.testEnv.request(http.MethodPost, "/api/v1/me/requests/"+id+"/approve", p.cookie, nil, nil)
}

func TestAgentAccounts(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	rec := a.do(http.MethodGet, "/api/v1/agent/accounts", a.token, nil)
	requireStatus(t, rec, http.StatusOK)
	list := decodeEnvelope[listData[model.AgentAccount]](t, rec)
	if list.Total != 1 || list.Items[0].CloudAccountID != demoAccountID || list.Items[0].Role != model.RoleMember ||
		list.Items[0].HighestPermission != "write" || strings.Join(list.Items[0].Resources, ",") != "dns,ecs,oss" {
		t.Fatalf("accounts = %+v", list)
	}
}

func TestCloudAccountIsFixedPerProvider(t *testing.T) {
	a := newAccessEnv(t, "")
	other := "acs:ram::6543210987654321:role/elsewhere"
	rec := a.sup.do(http.MethodPatch, "/api/v1/supervisor/accounts/"+a.providerID, model.UpdateProviderInput{RoleARN: &other})
	requireStatus(t, rec, http.StatusConflict)
	same := "acs:ram::" + demoAccountID + ":role/another-role"
	requireStatus(t, a.sup.do(http.MethodPatch, "/api/v1/supervisor/accounts/"+a.providerID, model.UpdateProviderInput{RoleARN: &same}), http.StatusOK)

	dup := model.CreateProviderInput{Name: "dup", Type: model.ProviderAliyun, Mode: model.ModeMock, Region: "cn-hangzhou",
		RoleARN: "acs:ram::" + demoAccountID + ":role/dup", AccessKeyID: "LTAI5tDupDupDupDup", AccessKeySecret: "placeholder-secret-value"}
	requireStatus(t, a.sup.do(http.MethodPost, "/api/v1/supervisor/accounts", dup), http.StatusConflict)
	for arn, want := range map[string]string{
		"acs:ram::1234567890123456:role/x": "1234567890123456", "acs:ram::12:role/x": "", "arn:aws:iam::1:role/x": "",
		"acs:ram::1234567890123456:user/x": "", "": "", "acs:ram::1234567890123456:role/": "",
	} {
		if got := model.CloudAccountIDFromRoleARN(model.ProviderAliyun, arn); got != want {
			t.Errorf("account of %q = %q, want %q", arn, got, want)
		}
	}
}

// The capability-lease API of the removed agent model is gone: nothing
// answers on its routes, with an agent token or with the old admin token.
func TestRemovedCapabilityAndAdminRoutesAreGone(t *testing.T) {
	a := newAccessEnv(t, model.RoleAdministrator)
	before := a.leaseCount()
	old := map[string]any{"capability_id": "aliyun.cloud.read", "reason": "look"}
	requireStatus(t, a.do(http.MethodPost, "/api/v1/agent/leases", a.token, old), http.StatusNotFound)
	requireStatus(t, a.do(http.MethodGet, "/api/v1/agent/capabilities", a.token, nil), http.StatusNotFound)
	template := map[string]any{"capability_id": "aliyun.access.ecs.full", "params": map[string]string{"resource_name": "*"}}
	requireStatus(t, a.do(http.MethodPost, "/api/v1/agent/leases", a.token, template), http.StatusNotFound)

	const oldAdminToken = "csg_adm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, path := range []string{"/api/v1/admin/login", "/api/v1/admin/providers", "/api/v1/admin/agents",
		"/api/v1/admin/capabilities", "/api/v1/admin/leases", "/api/v1/admin/policy", "/api/v1/admin/audit"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if code := a.do(method, path, oldAdminToken, nil).Code; code != http.StatusNotFound {
				t.Errorf("%s %s with an admin token = %d", method, path, code)
			}
			if code := a.sup.do(method, path, nil).Code; code != http.StatusNotFound {
				t.Errorf("%s %s as a supervisor = %d", method, path, code)
			}
		}
	}
	// An admin token is no credential anywhere else either.
	requireStatus(t, a.do(http.MethodGet, "/api/v1/supervisor/accounts", oldAdminToken, nil), http.StatusUnauthorized)
	requireStatus(t, a.do(http.MethodGet, "/api/v1/agent/me", oldAdminToken, nil), http.StatusUnauthorized)
	requireStatus(t, a.do(http.MethodGet, "/api/v1/me/requests", oldAdminToken, nil), http.StatusUnauthorized)
	if a.leaseCount() != before || a.minter.requestCount() != 0 {
		t.Fatal("a removed route created a lease")
	}
}

// A capability lease left over from the removed model (or put there behind
// the API) is not an access request, so its credential is never handed out
// and it ends at the next re-check.
func TestLegacyLeaseOfOwnedAgentEnds(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	ctx := context.Background()
	now := a.clock.Now()
	expires := now.Add(10 * time.Minute)
	lease := model.Lease{ID: "lea_legacy", AgentID: a.agent.ID, AgentName: a.agent.Name, CapabilityID: "aliyun.cloud.read",
		ProviderID: a.providerID, Status: model.LeaseActive, RequestedTTLSeconds: 600, EffectiveTTLSeconds: 600,
		CreatedAt: now, IssuedAt: &now, ExpiresAt: &expires, CredentialAvailable: true}
	if err := a.srv.db.CreateLease(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if rec := a.credential(lease.ID); rec.Code == http.StatusOK {
		t.Fatal("credential of a capability lease handed to an owned agent")
	}
	// Any role change of the owner sweeps it away.
	a.bind(a.mei, model.RoleGuest)
	if got := a.status(lease.ID); got != model.LeaseRevoked {
		t.Fatalf("legacy lease after a role change = %s", got)
	}
}

// ---- regression tests for the independent review of commit a4b5ad5 ----

// A burst of parallel requests gets exactly the agent's limits.
func TestRequestLimitsAreExactUnderBursts(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	const n = 20
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.requestRaw(a.token, accessInput("ecs", "read"))
		}()
	}
	wg.Wait()
	ctx := context.Background()
	active, err := a.srv.db.CountActiveLeases(ctx, a.agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if active != a.agent.MaxConcurrentLeases || a.minter.requestCount() != a.agent.MaxConcurrentLeases {
		t.Fatalf("%d active credentials and %d mints from one burst; the limit is %d", active, a.minter.requestCount(), a.agent.MaxConcurrentLeases)
	}
}

// Waiting requests count towards the limit, so an agent cannot fill its
// owner's inbox, and approval never exceeds the limit either.
func TestPendingRequestsAreBounded(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	var ids []string
	for i := 0; i < a.agent.MaxConcurrentLeases; i++ {
		req := a.request(accessInput("ecs", "write"))
		if req.Status != model.LeasePending {
			t.Fatalf("request %d = %s", i, req.Status)
		}
		ids = append(ids, req.ID)
	}
	if over := a.request(accessInput("ecs", "write")); over.Status != model.LeaseDenied {
		t.Fatalf("request beyond the limit = %s", over.Status)
	}
	rec := a.mei.do(http.MethodGet, "/api/v1/me/requests?status=pending", nil)
	if got := decodeEnvelope[listData[model.AccessRequest]](t, rec).Total; got != a.agent.MaxConcurrentLeases {
		t.Fatalf("%d requests waiting", got)
	}
	// A supervisor lowers the limit: it applies to an agent that signed in
	// before, at approval and for new requests alike.
	settings := model.DefaultPolicySettings()
	settings.MaxConcurrentLeasesPerAgent = 1
	requireStatus(t, a.sup.do(http.MethodPut, "/api/v1/supervisor/settings", settings), http.StatusOK)
	requireStatus(t, a.approve(a.mei, ids[0]), http.StatusOK)
	requireStatus(t, a.approve(a.mei, ids[1]), http.StatusConflict)
	if a.minter.requestCount() != 1 {
		t.Fatalf("minted %d times past the limit", a.minter.requestCount())
	}
	for _, id := range ids[1:] {
		requireStatus(t, a.mei.do(http.MethodPost, "/api/v1/me/requests/"+id+"/deny", model.DenyRequestInput{Reason: "over the limit"}), http.StatusOK)
	}
	if over := a.request(accessInput("ecs", "read")); over.Status != model.LeaseDenied {
		t.Fatalf("a second credential under a limit of 1 = %s", over.Status)
	}
	// Raising it applies at once too, without signing the agent in again.
	settings.MaxConcurrentLeasesPerAgent = 2
	requireStatus(t, a.sup.do(http.MethodPut, "/api/v1/supervisor/settings", settings), http.StatusOK)
	a.clock.Advance(2 * time.Minute) // past the requests-per-minute limit
	if second := a.request(accessInput("ecs", "read")); second.Status != model.LeaseActive {
		t.Fatalf("a second credential under a limit of 2 = %s", second.Status)
	}
}

func TestInputSizesAreBounded(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	before := a.leaseCount()
	for name, value := range map[string]string{
		"long instance id": "i-" + strings.Repeat("a", 63),
		"huge instance id": "i-" + strings.Repeat("a", 200000),
	} {
		in := accessInput("ecs", "read")
		in.ResourceName = value
		if rec := a.requestRaw(a.token, in); rec.Code != http.StatusBadRequest || rec.Body.Len() > 1000 {
			t.Errorf("%s: status %d, %d bytes", name, rec.Code, rec.Body.Len())
		}
	}
	in := accessInput("dns", "read")
	in.ResourceName = strings.Repeat("a.", 127) + "com" // 257 characters of valid labels
	requireStatus(t, a.requestRaw(a.token, in), http.StatusBadRequest)
	if a.leaseCount() != before {
		t.Fatal("an oversized request was stored")
	}

	req := a.request(accessInput("ecs", "read"))
	long := model.RevokeLeaseInput{Reason: strings.Repeat("x", 501)}
	requireStatus(t, a.do(http.MethodPost, "/api/v1/agent/leases/"+req.ID+"/revoke", a.token, long), http.StatusBadRequest)
	requireStatus(t, a.sup.do(http.MethodPost, "/api/v1/supervisor/leases/"+req.ID+"/revoke", long), http.StatusBadRequest)
	if a.status(req.ID) != model.LeaseActive {
		t.Fatal("a refused revoke changed the lease")
	}
	requireStatus(t, a.do(http.MethodPost, "/api/v1/agent/leases/"+req.ID+"/revoke", a.token, model.RevokeLeaseInput{Reason: "done"}), http.StatusOK)
}

// The note a person writes when approving is not shown to the agent.
func TestApprovalNoteIsNotShownToTheAgent(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	req := a.request(accessInput("ecs", "write"))
	rec := a.mei.do(http.MethodPost, "/api/v1/me/requests/"+req.ID+"/approve", map[string]string{"note": "internal: watch this agent"})
	requireStatus(t, rec, http.StatusOK)
	for _, path := range []string{"/api/v1/agent/leases/" + req.ID, "/api/v1/agent/leases", "/api/v1/agent/access-requests/" + req.ID} {
		rec := a.do(http.MethodGet, path, a.token, nil)
		requireStatus(t, rec, http.StatusOK)
		if strings.Contains(rec.Body.String(), "watch this agent") {
			t.Errorf("%s shows the approval note to the agent", path)
		}
	}
	if stored, _ := a.srv.db.GetLease(context.Background(), req.ID); stored.ApprovalNote != "internal: watch this agent" {
		t.Fatal("the note was not kept for people")
	}
}

// A role on one cloud account gives nothing on another.
func TestRoleOnOneAccountDoesNotReachAnother(t *testing.T) {
	a := newAccessEnv(t, model.RoleAdministrator)
	rec := a.sup.do(http.MethodPost, "/api/v1/supervisor/accounts", model.CreateProviderInput{
		Name: "second", Type: model.ProviderAliyun, Mode: model.ModeMock, Region: "cn-hangzhou",
		RoleARN: "acs:ram::6543210987654321:role/csg", AccessKeyID: "LTAI5tSecondAccount", AccessKeySecret: "placeholder-secret-value"})
	requireStatus(t, rec, http.StatusCreated)
	second := decodeEnvelope[model.Provider](t, rec)
	in := accessInput("ecs", "read")
	in.CloudAccountID = second.CloudAccountID
	requireStatus(t, a.requestRaw(a.token, in), http.StatusForbidden)

	// Bound as guest there: read works, write is denied, though the owner
	// is an administrator of the first account.
	requireStatus(t, a.sup.do(http.MethodPut, "/api/v1/supervisor/accounts/"+second.ID+"/people/"+a.mei.person.ID,
		model.PutBindingInput{Role: model.RoleGuest}), http.StatusOK)
	if req := a.request(in); req.Status != model.LeaseActive || req.CloudAccountID != second.CloudAccountID {
		t.Fatalf("read on the second account = %+v", req)
	}
	in.Permission, in.Reason = "write", "change"
	if req := a.request(in); req.Status != model.LeaseDenied {
		t.Fatalf("write on the second account = %s", req.Status)
	}
}

// Revocations caused by a role change name the supervisor who made it. A
// supervisor can stop an access request but never grant one.
func TestRevocationAttributionAndSupervisorLimits(t *testing.T) {
	a := newAccessEnv(t, model.RoleMember)
	write := a.request(accessInput("ecs", "write"))
	requireStatus(t, a.approve(a.mei, write.ID), http.StatusOK)
	a.bind(a.mei, model.RoleGuest)
	found := false
	for _, ev := range a.listAudit("lease.revoked") {
		if ev.TargetID == write.ID {
			found = ev.Metadata["caused_by"] == "person:"+a.sup.person.ID && ev.Metadata["cause"] == "binding_reduced"
		}
	}
	if !found {
		t.Fatalf("revocation does not name the supervisor: %+v", a.listAudit("lease.revoked"))
	}

	a.bind(a.mei, model.RoleMember)
	pending := a.request(accessInput("ecs", "write"))
	requireStatus(t, a.sup.do(http.MethodPost, "/api/v1/supervisor/leases/"+pending.ID+"/approve", nil), http.StatusNotFound)
	requireStatus(t, a.sup.do(http.MethodPost, "/api/v1/supervisor/leases/"+pending.ID+"/deny", model.DenyLeaseInput{Reason: "stop"}), http.StatusOK)
	requireStatus(t, a.sup.do(http.MethodPost, "/api/v1/supervisor/leases/"+pending.ID+"/deny", model.DenyLeaseInput{Reason: "again"}), http.StatusConflict)
	requireStatus(t, a.approve(a.mei, pending.ID), http.StatusConflict)
	if a.status(pending.ID) != model.LeaseDenied || a.minter.requestCount() != 1 {
		t.Fatal("a request a supervisor stopped was issued")
	}
}

// requireOnlyListingBeyond checks a one-resource policy: every Allow
// statement that reaches beyond the named resource holds nothing but the
// single list action (ecs:DescribeInstances); every other action is on that
// resource only.
func requireOnlyListingBeyond(t *testing.T, policy, resource string) {
	t.Helper()
	var doc struct {
		Statement []struct {
			Effect   string
			Action   []string
			Resource any
		}
	}
	if err := json.Unmarshal([]byte(policy), &doc); err != nil {
		t.Fatalf("policy: %v", err)
	}
	for _, st := range doc.Statement {
		if st.Effect != "Allow" {
			continue
		}
		res, _ := json.Marshal(st.Resource)
		if string(res) == `["`+resource+`"]` {
			continue
		}
		if len(st.Action) != 1 || st.Action[0] != "ecs:DescribeInstances" {
			t.Fatalf("a statement beyond %s allows %v on %s: %s", resource, st.Action, res, policy)
		}
	}
}

// An Alibaba credential carries the account's region, as an AWS one carries
// AWS_REGION: the Alibaba Cloud CLI refuses to run without one (issue 6).
func TestAlibabaCredentialCarriesRegion(t *testing.T) {
	a := newAccessEnv(t, model.RoleGuest)
	req := a.request(accessInput("ecs", "read"))
	rec := a.credential(req.ID)
	requireStatus(t, rec, http.StatusOK)
	var names []string
	got := map[string]string{}
	for _, kv := range decodeEnvelope[model.CredentialEnvelope](t, rec).Env {
		names = append(names, kv.Name)
		got[kv.Name] = kv.Value
	}
	want := "ALIBABA_CLOUD_ACCESS_KEY_ID,ALIBABA_CLOUD_ACCESS_KEY_SECRET,ALIBABA_CLOUD_SECURITY_TOKEN," +
		"ALIBABA_CLOUD_REGION_ID,CSG_LEASE_ID,CSG_SERVER,CSG_CAPABILITY"
	if strings.Join(names, ",") != want || got["ALIBABA_CLOUD_REGION_ID"] != demoProviderRegion {
		t.Fatalf("environment %v, region %q", names, got["ALIBABA_CLOUD_REGION_ID"])
	}
}
