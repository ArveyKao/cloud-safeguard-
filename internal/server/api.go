package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/arveykao/cloud-safeguard/internal/model"
	"github.com/arveykao/cloud-safeguard/internal/policy"
	"github.com/arveykao/cloud-safeguard/internal/store"
	"github.com/arveykao/cloud-safeguard/internal/token"
)

// agentContextKey keys the authenticated agent in a request context.
type agentContextKey struct{}

// agentFromContext returns the authenticated agent for an agent request.
func agentFromContext(ctx context.Context) (model.Agent, bool) {
	ag, ok := ctx.Value(agentContextKey{}).(model.Agent)
	return ag, ok
}

// buildHandler assembles the complete HTTP surface: health, sign-in, the
// person, supervisor and agent APIs, the mock cloud and the embedded console.
func (s *Server) buildHandler() http.Handler {
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("GET /api/v1/agent/me", s.handleAgentMe)
	agentMux.HandleFunc("GET /api/v1/agent/leases", s.handleAgentListLeases)
	agentMux.HandleFunc("GET /api/v1/agent/leases/{id}", s.handleAgentGetLease)
	agentMux.HandleFunc("POST /api/v1/agent/leases/{id}/credential", s.handleAgentFetchCredential)
	agentMux.HandleFunc("POST /api/v1/agent/leases/{id}/revoke", s.handleAgentRevokeLease)
	agentMux.HandleFunc("POST /api/v1/agent/heartbeat", s.handleAgentHeartbeat)
	// Access requests (CONTRACT §17.4). The request ID is also the lease ID
	// for the credential and revoke endpoints above.
	agentMux.HandleFunc("GET /api/v1/agent/accounts", s.handleAgentListAccounts)
	agentMux.HandleFunc("GET /api/v1/agent/products", s.handleAgentListProducts)
	agentMux.HandleFunc("POST /api/v1/agent/access-requests", s.handleAgentCreateAccessRequest)
	agentMux.HandleFunc("POST /api/v1/agent/long-lived", s.handleAgentLongLivedRequest)
	agentMux.HandleFunc("GET /api/v1/agent/access-requests/{id}", s.handleAgentGetAccessRequest)
	agentMux.HandleFunc("POST /api/v1/agent/access-requests/{id}/refresh", s.handleAgentRefreshAccessRequest)
	agentMux.HandleFunc("/", s.handleUnknownAPI)
	s.agentAPI = agentMux

	// Human sign-in (CONTRACT §17.3). Setup and login are unauthenticated.
	authMux := http.NewServeMux()
	authMux.Handle("POST /api/v1/auth/setup/begin", s.requireSameOrigin(http.HandlerFunc(s.handleSetupBegin)))
	authMux.Handle("POST /api/v1/auth/setup/finish", s.requireSameOrigin(http.HandlerFunc(s.handleSetupFinish)))
	authMux.Handle("POST /api/v1/auth/login", s.requireSameOrigin(http.HandlerFunc(s.handleLogin)))
	authMux.Handle("POST /api/v1/auth/logout", s.requireSession(http.HandlerFunc(s.handleLogout)))
	authMux.Handle("GET /api/v1/auth/me", s.requireSession(http.HandlerFunc(s.handleAuthMe)))
	authMux.HandleFunc("/", s.handleUnknownAPI)

	// Agent-first sign-in: the agent's two calls need no authentication; the
	// person's side runs in their console session.
	signInMux := http.NewServeMux()
	signInMux.Handle("POST /api/v1/agent-signin/start", s.requireSameOrigin(http.HandlerFunc(s.handleAgentSignInStart)))
	signInMux.Handle("POST /api/v1/agent-signin/token", s.requireSameOrigin(http.HandlerFunc(s.handleAgentSignInToken)))
	signInMux.HandleFunc("/", s.handleUnknownAPI)

	meMux := http.NewServeMux()
	meMux.HandleFunc("GET /api/v1/me/signins/{code}", s.handleGetSignIn)
	meMux.HandleFunc("POST /api/v1/me/signins/{code}/approve", s.consoleOnly(s.handleApproveSignIn))
	meMux.HandleFunc("POST /api/v1/me/signins/{code}/deny", s.handleDenySignIn)
	meMux.HandleFunc("GET /api/v1/me/agents", s.handleListMyAgents)
	meMux.HandleFunc("POST /api/v1/me/agents/{id}/revoke", s.handleRevokeMyAgent)
	meMux.HandleFunc("PUT /api/v1/me/accounts/{provider}/mode", s.handleSetMyAccountMode)
	meMux.HandleFunc("GET /api/v1/me/accounts", s.handleListMyAccounts)
	meMux.HandleFunc("GET /api/v1/me/requests", s.handleListMyRequests)
	meMux.HandleFunc("POST /api/v1/me/requests/{id}/approve", s.consoleOnly(s.handleApproveMyRequest))
	// Command-line sign-ins and sessions of the person (CONTRACT §17.9).
	meMux.HandleFunc("GET /api/v1/me/cli-signins/{code}", s.handleGetCLISignIn)
	meMux.HandleFunc("POST /api/v1/me/cli-signins/{code}/approve", s.consoleOnly(s.handleApproveCLISignIn))
	meMux.HandleFunc("POST /api/v1/me/cli-signins/{code}/deny", s.handleDenyCLISignIn)
	meMux.HandleFunc("POST /api/v1/me/cli-signins/{code}/cancel", s.handleCancelCLISignIn)
	meMux.HandleFunc("POST /api/v1/me/long-lived", s.handleMyLongLivedRequest)
	meMux.HandleFunc("GET /api/v1/me/long-lived", s.handleListMyLongLived)
	meMux.HandleFunc("POST /api/v1/me/long-lived/{id}/revoke", s.handleRevokeLongLived(true))
	meMux.HandleFunc("GET /api/v1/me/long-lived-requests/{key}", s.handleGetLongLivedRequest)
	meMux.HandleFunc("POST /api/v1/me/long-lived-requests/{key}/create", s.consoleOnly(s.handleCreateLongLived))
	meMux.HandleFunc("POST /api/v1/me/long-lived-requests/{key}/deny", s.handleDenyLongLivedRequest)
	meMux.HandleFunc("GET /api/v1/me/mcp-connections/{key}", s.handleGetMCPConnection)
	meMux.HandleFunc("POST /api/v1/me/mcp-connections/{key}/approve", s.consoleOnly(s.handleApproveMCPConnection))
	meMux.HandleFunc("POST /api/v1/me/mcp-connections/{key}/deny", s.handleDenyMCPConnection)
	meMux.HandleFunc("GET /api/v1/me/cli-sessions", s.handleListCLISessions)
	meMux.HandleFunc("POST /api/v1/me/cli-sessions/{id}/revoke", s.handleRevokeCLISession)
	meMux.HandleFunc("POST /api/v1/me/requests/{id}/deny", s.handleDenyMyRequest)
	meMux.HandleFunc("POST /api/v1/me/requests/{id}/revoke", s.handleRevokeMyRequest)
	meMux.HandleFunc("/", s.handleUnknownAPI)

	supervisorMux := http.NewServeMux()
	supervisorMux.HandleFunc("GET /api/v1/supervisor/people", s.handleListPeople)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/people", s.handleCreatePerson)
	supervisorMux.HandleFunc("PATCH /api/v1/supervisor/people/{id}", s.handleUpdatePerson)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/people/{id}/reset", s.handleResetPerson)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/bindings", s.handleListBindings)
	supervisorMux.HandleFunc("PUT /api/v1/supervisor/accounts/{provider}/people/{person}", s.handlePutBinding)
	supervisorMux.HandleFunc("DELETE /api/v1/supervisor/accounts/{provider}/people/{person}", s.handleDeleteBinding)
	// Cloud accounts, settings, audit and the emergency stop (CONTRACT §17.8).
	// Actions are attributed to the signed-in supervisor. There is
	// deliberately no approve route: a supervisor can stop any request or
	// credential but never grant one for somebody else's agent.
	supervisorMux.HandleFunc("GET /api/v1/supervisor/accounts", s.handleListAccounts)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/accounts", s.consoleOnly(s.handleCreateAccount))
	supervisorMux.HandleFunc("GET /api/v1/supervisor/accounts/{id}", s.handleGetAccount)
	supervisorMux.HandleFunc("PATCH /api/v1/supervisor/accounts/{id}", s.handleUpdateAccount)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/accounts/{id}/rotate", s.handleRotateAccount)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/accounts/{id}/test", s.handleTestAccount)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/settings", s.handleGetSettings)
	supervisorMux.HandleFunc("PUT /api/v1/supervisor/settings", s.handlePutSettings)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/audit", s.handleListAudit)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/audit/verify", s.handleVerifyAudit)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/long-lived", s.handleListAllLongLived)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/long-lived/{id}/revoke", s.handleRevokeLongLived(false))
	supervisorMux.HandleFunc("PUT /api/v1/supervisor/accounts/{provider}/user-admin", s.consoleOnly(s.handleSetUserAdmin))
	supervisorMux.HandleFunc("DELETE /api/v1/supervisor/accounts/{provider}/user-admin", s.handleClearUserAdmin)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/leases", s.handleListLeases)
	supervisorMux.HandleFunc("GET /api/v1/supervisor/leases/{id}", s.handleGetLease)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/leases/{id}/deny", s.handleDenyLease)
	supervisorMux.HandleFunc("POST /api/v1/supervisor/leases/{id}/revoke", s.handleRevokeLease)
	supervisorMux.HandleFunc("/", s.handleUnknownAPI)

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", s.handleHealth)
	root.Handle("/api/v1/auth/", authMux)
	root.Handle("/api/v1/agent-signin/", signInMux)
	personSignInMux := http.NewServeMux()
	personSignInMux.Handle("POST /api/v1/person-signin/start", s.requireSameOrigin(http.HandlerFunc(s.handlePersonSignInStart)))
	personSignInMux.Handle("POST /api/v1/person-signin/token", s.requireSameOrigin(http.HandlerFunc(s.handlePersonSignInToken)))
	personSignInMux.HandleFunc("/", s.handleUnknownAPI)
	root.Handle("/api/v1/person-signin/", personSignInMux)
	root.Handle("/api/v1/me/", s.requireSession(meMux))
	root.Handle("/api/v1/supervisor/", s.requireSession(s.requireSupervisor(supervisorMux)))
	root.Handle("/api/v1/agent/", s.requireAgent(agentMux))
	// Remote MCP and its OAuth sign-in (CONTRACT §17.10).
	root.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	root.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handleProtectedResourceMetadata)
	root.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleAuthorizationServerMetadata)
	root.HandleFunc("POST /oauth/register", s.handleOAuthRegister)
	root.HandleFunc("GET /oauth/authorize", s.handleOAuthAuthorize)
	root.HandleFunc("POST /oauth/token", s.handleOAuthToken)
	root.Handle("/mcp", s.mcpGate(s.requireAgent(http.HandlerFunc(s.handleMCP))))
	root.HandleFunc("POST "+credentialLinkPrefix+"{token}", s.handleCredentialLink)
	root.HandleFunc("/mock-cloud/", s.handleMockCloud)
	root.HandleFunc("/", s.handleStatic)

	return s.withAccessLog(securityHeaders(s.recoverPanics(runToCompletion(root))))
}

// ================= middleware =================

// requireAgent authenticates an agent bearer token and rejects suspended or
// revoked agents on every agent endpoint.
func (s *Server) requireAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain, ok := bearerToken(r)
		if !ok {
			s.writeError(w, http.StatusUnauthorized, model.ErrCodeUnauthorized, "missing or malformed bearer token")
			return
		}
		if token.Kind(plain) != "agent" {
			// A token of the wrong kind is always 401 (CONTRACT §2).
			s.writeError(w, http.StatusUnauthorized, model.ErrCodeUnauthorized, "agent token required")
			return
		}
		ag, err := s.db.GetAgentByTokenHash(r.Context(), token.Hash(plain))
		if err != nil {
			s.systemAudit(r.Context(), "auth.agent_auth_failed", "denied", "warning", "agent", "", map[string]any{
				"remote_addr":  s.clientAddr(r),
				"token_prefix": token.DisplayPrefix(plain),
				"reason":       "unknown token",
			})
			s.writeError(w, http.StatusUnauthorized, model.ErrCodeUnauthorized, "invalid agent token")
			return
		}
		if ag.Status != model.AgentActive {
			s.systemAudit(r.Context(), "auth.agent_auth_failed", "denied", "warning", "agent", ag.ID, map[string]any{
				"remote_addr":  s.clientAddr(r),
				"token_prefix": token.DisplayPrefix(plain),
				"reason":       "agent is " + string(ag.Status),
			})
			s.writeError(w, http.StatusForbidden, model.ErrCodeForbidden, "agent is "+string(ag.Status))
			return
		}
		// An owned agent acts only while its owner is active (§17.1).
		if problem, err := s.agentOwnerProblem(r.Context(), ag); err != nil {
			s.internalError(w, "check agent owner", err)
			return
		} else if problem != "" {
			s.systemAudit(r.Context(), "auth.agent_auth_failed", "denied", "warning", "agent", ag.ID, map[string]any{
				"remote_addr":  s.clientAddr(r),
				"token_prefix": token.DisplayPrefix(plain),
				"reason":       problem,
			})
			s.writeError(w, http.StatusForbidden, model.ErrCodeForbidden, problem)
			return
		}
		// Refresh last_seen_at at most once per 60 s.
		now := s.nowUTC()
		if ag.LastSeenAt == nil || now.Sub(*ag.LastSeenAt) >= time.Minute {
			if err := s.db.TouchAgentSeen(r.Context(), ag.ID, now); err == nil {
				seen := now
				ag.LastSeenAt = &seen
			}
		}
		ctx := context.WithValue(r.Context(), agentContextKey{}, ag)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// responseRecorder captures the response status for the access log.
type responseRecorder struct {
	http.ResponseWriter
	status int
}

func (rw *responseRecorder) WriteHeader(code int) {
	if rw.status != 0 {
		return
	}
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseRecorder) Write(b []byte) (int, error) {
	if rw.status == 0 {
		rw.status = http.StatusOK
	}
	return rw.ResponseWriter.Write(b)
}

func (rw *responseRecorder) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (rw *responseRecorder) Unwrap() http.ResponseWriter { return rw.ResponseWriter }

// withAccessLog logs "method path status duration_ms" lines. Never logs
// headers, bodies or query strings (they can carry secrets).
func (s *Server) withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &responseRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		s.logf("%s %s %d %dms", r.Method, logPath(r.URL.Path), status, time.Since(start).Milliseconds())
	})
}

// logPath is the request path as written to the access log, the audit log
// and panic messages. A sign-in user code (of an agent or of csg) or an MCP
// connection key is an approval secret while pending, and a credential link
// is a secret until used, so they are masked: everything after the prefix,
// except a final approve or deny.
func logPath(path string) string {
	for _, prefix := range []string{"/api/v1/me/signins/", "/api/v1/me/cli-signins/", "/api/v1/me/mcp-connections/",
		"/api/v1/me/long-lived-requests/", credentialLinkPrefix} {
		i := strings.Index(path, prefix)
		if i < 0 {
			i = strings.Index(strings.ToLower(path), strings.ToLower(prefix))
		}
		if i < 0 {
			continue
		}
		rest := path[i+len(prefix):]
		if rest == "" {
			return path
		}
		masked := path[:i+len(prefix)] + "***"
		for _, action := range []string{"/approve", "/deny", "/create"} {
			if strings.HasSuffix(rest, action) {
				return masked + action
			}
		}
		return masked
	}
	return path
}

// recoverPanics turns a handler panic into a JSON 500 without leaking details.
func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logf("panic serving %s %s: %v", r.Method, logPath(r.URL.Path), rec)
				s.writeError(w, http.StatusInternalServerError, model.ErrCodeInternal, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ================= JSON helpers =================

// dataEnvelope is the success envelope: {"data": <payload>}.
type dataEnvelope struct {
	Data any `json:"data"`
}

// listData is the collection payload inside the success envelope.
type listData[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

// writeData writes a success envelope.
func (s *Server) writeData(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// API responses are per-identity and may carry one-time secrets.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(dataEnvelope{Data: payload}); err != nil {
		s.logf("write response: %v", err)
	}
}

// writeList writes a {"data":{"items":[...],"total":N}} envelope.
func writeList[T any](s *Server, w http.ResponseWriter, status int, items []T, total int) {
	if items == nil {
		items = []T{}
	}
	s.writeData(w, status, listData[T]{Items: items, Total: total})
}

// writeError writes the standard error envelope.
func (s *Server) writeError(w http.ResponseWriter, status int, code, message string) {
	s.writeErrorDetails(w, status, code, message, nil)
}

// writeErrorDetails writes the standard error envelope with details.
func (s *Server) writeErrorDetails(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := model.ErrorBody{Error: model.ErrorDetail{Code: code, Message: message, Details: details}}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		s.logf("write error response: %v", err)
	}
}

// badRequest writes a 400 invalid_request error.
func (s *Server) badRequest(w http.ResponseWriter, message string) {
	s.writeError(w, http.StatusBadRequest, model.ErrCodeInvalidRequest, message)
}

// storeErrorResponse maps a store error onto the API error envelope.
func (s *Server) storeErrorResponse(w http.ResponseWriter, err error, notFoundMessage string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		if notFoundMessage == "" {
			notFoundMessage = "not found"
		}
		s.writeError(w, http.StatusNotFound, model.ErrCodeNotFound, notFoundMessage)
	case errors.Is(err, store.ErrConflict):
		s.writeError(w, http.StatusConflict, model.ErrCodeConflict, "resource already exists")
	default:
		s.logf("store error: %v", err)
		s.writeError(w, http.StatusInternalServerError, model.ErrCodeInternal, "internal error")
	}
}

// decodeJSON decodes an optional JSON request body (limit 1 MiB). An empty body
// decodes to the zero value of dst.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	if r.ContentLength == 0 {
		return nil
	}
	body := http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty body
		}
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return errors.New("request body exceeds the 1 MiB limit")
		}
		return err
	}
	// Reject trailing data so clients cannot smuggle a second document.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON document")
	}
	return nil
}

// ================= auth / request helpers =================

// bearerToken extracts a bearer token from the Authorization header.
func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", false
	}
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	value := strings.TrimSpace(rest)
	if value == "" {
		return "", false
	}
	return value, true
}

// parseTrustedProxies parses Config.TrustedProxies (addresses or CIDRs).
func parseTrustedProxies(raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("server: trusted proxy %q is not an IP address or CIDR range", item)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func (s *Server) isTrustedProxy(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range s.trustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// clientAddr returns the client's IP address for rate limits, the sign-in
// approval screen and audit metadata. It is the direct peer, unless that
// peer is a configured trusted proxy: then it is the right-most
// X-Forwarded-For entry that is not itself a trusted proxy. A forwarded
// header from any other peer is ignored, so a client cannot spoof it.
func (s *Server) clientAddr(r *http.Request) string {
	peer := remoteHost(r)
	if len(s.trustedProxies) == 0 || !s.isTrustedProxy(peer) {
		return peer
	}
	entries := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(entries) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil {
			break // malformed: trust nothing further left
		}
		if !s.isTrustedProxy(addr.String()) {
			return addr.Unmap().String()
		}
	}
	return peer
}

// remoteHost returns the direct peer's IP (without port).
func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// intQuery parses an optional integer query parameter.
func intQuery(r *http.Request, key string, defaultValue int) (int, error) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return defaultValue, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	return v, nil
}

// limitOffset parses the standard pagination query parameters.
func limitOffset(r *http.Request) (limit, offset int, err error) {
	limit, err = intQuery(r, "limit", 50)
	if err != nil {
		return 0, 0, err
	}
	offset, err = intQuery(r, "offset", 0)
	if err != nil {
		return 0, 0, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		return 0, 0, errors.New("offset must not be negative")
	}
	return limit, offset, nil
}

// timeQuery parses an optional timestamp query parameter. It accepts RFC3339
// and integer unix seconds/milliseconds (the console sends RFC3339).
func timeQuery(r *http.Request, key string) (time.Time, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n > 1_000_000_000_000 { // milliseconds
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("%s must be an RFC3339 timestamp or unix time", key)
}

// ================= misc helpers =================

// newID generates a domain identifier with the given prefix.
func newID(prefix string) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + hex.EncodeToString(buf), nil
}

// maskAccessKeyID renders an AccessKey ID for display: first4****last4.
func maskAccessKeyID(id string) string {
	if id == "" {
		return ""
	}
	if len(id) <= 8 {
		return "****"
	}
	return id[:4] + "****" + id[len(id)-4:]
}

// sanitizeMessage normalizes an error message for persistence/audit responses.
// It strips control characters and truncates long provider messages; callers
// must only pass messages that cannot contain secrets.
func sanitizeMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	var b strings.Builder
	for _, r := range msg {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(' ')
			continue
		}
		if r < 0x20 {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	const maxLen = 500
	if len(out) > maxLen {
		out = out[:maxLen] + "…"
	}
	return out
}

// sanitizeSessionName keeps a role-session name within Alibaba Cloud limits
// ([A-Za-z0-9._-], 2-64 chars) as required by CONTRACT §8.1.
func sanitizeSessionName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := b.String()
	for len(out) < 2 {
		out += "x"
	}
	return out
}

// ================= audit helpers =================

// appendAudit appends an audit event, logging (never leaking) append failures.
func (s *Server) appendAudit(ctx context.Context, ev model.AuditEvent) {
	// An audit record must not be lost because the caller went away.
	if err := s.db.AppendAudit(context.WithoutCancel(ctx), &ev); err != nil {
		s.logf("audit append failed: %v", err)
	}
}

// agentAudit appends an audit event attributed to an agent.
func (s *Server) agentAudit(ctx context.Context, ag model.Agent, action, status, severity, targetType, targetID string, metadata map[string]any) {
	// Every event of an owned agent also names the person behind it (§17.6).
	if ag.OwnerID != "" {
		withOwner := make(map[string]any, len(metadata)+1)
		for k, v := range metadata {
			withOwner[k] = v
		}
		withOwner["owner_id"] = ag.OwnerID
		metadata = withOwner
	}
	s.appendAudit(ctx, model.AuditEvent{
		ActorType:  "agent",
		ActorID:    ag.ID,
		ActorName:  ag.Name,
		Action:     action,
		Status:     status,
		Severity:   severity,
		TargetType: targetType,
		TargetID:   targetID,
		Metadata:   metadata,
	})
}

// actorAudit appends an audit event attributed to the person whose console
// session the request runs in. Without a session (a sweep, a startup check)
// the event is the control plane's own.
func (s *Server) actorAudit(ctx context.Context, action, status, severity, targetType, targetID string, metadata map[string]any) {
	if sc, ok := sessionFromContext(ctx); ok {
		s.personAudit(ctx, sc.person, action, status, severity, targetType, targetID, metadata)
		return
	}
	s.systemAudit(ctx, action, status, severity, targetType, targetID, metadata)
}

// systemAudit appends an audit event attributed to the control plane itself.
func (s *Server) systemAudit(ctx context.Context, action, status, severity, targetType, targetID string, metadata map[string]any) {
	s.appendAudit(ctx, model.AuditEvent{
		ActorType:  "system",
		ActorID:    "system",
		ActorName:  model.ProductName,
		Action:     action,
		Status:     status,
		Severity:   severity,
		TargetType: targetType,
		TargetID:   targetID,
		Metadata:   metadata,
	})
}

// logf writes a control-plane log line. Callers must never pass secrets.
func (s *Server) logf(format string, args ...any) {
	if s.logWriter != nil {
		s.logWriter.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

// denySeverity returns the audit severity for a denial/revocation event.
func denySeverity(breakGlass bool) string {
	if breakGlass {
		return "critical"
	}
	return "warning"
}

// approveSeverity returns the audit severity for an auto/manual approval.
func approveSeverity(breakGlass bool) string {
	if breakGlass {
		return "critical"
	}
	return "info"
}

// denyDecisionReasons extracts the deny reasons of a policy decision as
// non-secret metadata for the audit log.
func denyDecisionReasons(decision model.PolicyDecision) []string {
	out := make([]string, 0, 4)
	for _, r := range decision.Reasons {
		if r.Outcome == policy.OutcomeDeny {
			out = append(out, r.Rule)
		}
	}
	return out
}

// runToCompletion detaches state-changing requests from the client's
// connection. A browser that aborts after an authority change has been
// written (a cloud account disabled, settings lowered, a key rotated) would
// otherwise cancel the request context and stop the lease sweep and the
// audit record that follow the write, leaving a committed change with no
// record of who made it. Reads stay cancellable.
func runToCompletion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isSafeMethod(r.Method) {
			r = r.WithContext(context.WithoutCancel(r.Context()))
		}
		next.ServeHTTP(w, r)
	})
}

// contentSecurityPolicy allows only the console's own files: no inline
// script, no other origins, and no framing by any page.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// securityHeaders sets the browser protections on every response. Framing
// is refused so no other page, same-site ones included, can overlay the
// console and trick a click on Approve or Disable.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
