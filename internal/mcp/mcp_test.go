package mcp_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/arveykao/cloud-safeguard/internal/mcp"
	"github.com/arveykao/cloud-safeguard/internal/model"
)

type fakeBackend struct {
	t        *testing.T
	accounts []model.AgentAccount
	products model.ListResponse[model.AgentProduct]
	lastPath string
}

func (b *fakeBackend) Call(_ context.Context, method, path string, _, out any) error {
	b.lastPath = method + " " + path
	switch {
	case method == "GET" && path == "/api/v1/agent/accounts":
		raw, _ := json.Marshal(map[string]any{"items": b.accounts})
		return json.Unmarshal(raw, out)
	case method == "GET" && strings.HasPrefix(path, "/api/v1/agent/products"):
		raw, _ := json.Marshal(b.products)
		return json.Unmarshal(raw, out)
	default:
		b.t.Fatalf("unexpected %s %s", method, path)
		return nil
	}
}

func TestSearchProductsTool(t *testing.T) {
	b := &fakeBackend{
		t: t,
		products: model.ListResponse[model.AgentProduct]{
			Items: []model.AgentProduct{{Service: "ec2", Title: "Amazon EC2", Levels: []string{"read", "write", "full"}}},
			Total: 1,
		},
	}
	s := &mcp.Server{
		Backend:               b,
		Versions:              []string{"2025-06-18"},
		CredentialDescription: "cred",
		RevokeDescription:     "revoke",
		PrepareCredential:     func(context.Context, string) (map[string]any, error) { return nil, nil },
	}
	found := false
	for _, tool := range s.Tools() {
		if tool.Name == "search_products" {
			found = true
		}
	}
	if !found {
		t.Fatal("tools/list missing search_products")
	}
	req := mcp.Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"search_products","arguments":{"provider_type":"aws","query":"ec2"}}`),
	}
	resp, reply := s.Handle(context.Background(), req)
	if !reply || resp.Error != nil {
		t.Fatalf("response = %+v", resp)
	}
	result, _ := resp.Result.(mcp.ToolResult)
	if result.IsError || len(result.Content) == 0 {
		t.Fatalf("tool result = %+v", result)
	}
	if !strings.Contains(result.Content[0].Text, `"service": "ec2"`) {
		t.Fatalf("search_products text = %s", result.Content[0].Text)
	}
	if !strings.Contains(b.lastPath, "provider_type=aws") || !strings.Contains(b.lastPath, "q="+url.QueryEscape("ec2")) {
		t.Fatalf("backend path = %q", b.lastPath)
	}
}

func TestRequestAccessDescriptionsMentionProducts(t *testing.T) {
	s := &mcp.Server{
		Versions:              []string{"2025-06-18"},
		CredentialDescription: "cred",
		RevokeDescription:     "revoke",
	}
	var resourceDesc, nameDesc, listDesc string
	for _, tool := range s.Tools() {
		switch tool.Name {
		case "list_accounts":
			listDesc = tool.Description
		case "request_access":
			props, _ := tool.InputSchema["properties"].(map[string]any)
			resource, _ := props["resource"].(map[string]any)
			resourceDesc, _ = resource["description"].(string)
			name, _ := props["resource_name"].(map[string]any)
			nameDesc, _ = name["description"].(string)
		}
	}
	if !strings.Contains(resourceDesc, "search_products") {
		t.Fatalf("resource description = %q", resourceDesc)
	}
	if !strings.Contains(nameDesc, "ARN") {
		t.Fatalf("resource_name description = %q", nameDesc)
	}
	if !strings.Contains(listDesc, "products") {
		t.Fatalf("list_accounts description = %q", listDesc)
	}
}
