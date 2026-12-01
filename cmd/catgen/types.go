package main

// Catalog is the frozen on-disk shape for aws.json.gz / aliyun.json.gz.
type Catalog struct {
	Cloud    string    `json:"cloud"`
	Source   string    `json:"source"`
	Fetched  string    `json:"fetched"`
	Services []Service `json:"services"`
}

// Service is one IAM/RAM prefix with its actions.
type Service struct {
	Service  string   `json:"service"`
	Title    string   `json:"title"`
	Products []string `json:"products,omitempty"` // aliyun only
	Actions  []Action `json:"actions"`
}

// Action is one IAM/RAM action name (without the "service:" prefix).
type Action struct {
	Name          string `json:"name"`
	Access        string `json:"access"`
	Risk          string `json:"risk,omitempty"`
	Charge        string `json:"charge,omitempty"`
	ResourceLevel bool   `json:"resource_level"`
}

// accessRank orders access values for merge: more dangerous wins.
// list < read < tagging < update < write < create < delete < permissions < unknown
func accessRank(a string) int {
	switch a {
	case "list":
		return 1
	case "read":
		return 2
	case "tagging":
		return 3
	case "update":
		return 4
	case "write":
		return 5
	case "create":
		return 6
	case "delete":
		return 7
	case "permissions":
		return 8
	case "unknown":
		return 9
	default:
		return 0
	}
}

// mergeAction folds b into a, keeping the more dangerous values.
// resource_level stays true only when every occurrence is true.
func mergeAction(a, b Action) Action {
	out := a
	if accessRank(b.Access) > accessRank(a.Access) {
		out.Access = b.Access
	}
	if b.Risk == "high" || a.Risk == "high" {
		out.Risk = "high"
	}
	if b.Charge == "paid" || a.Charge == "paid" {
		out.Charge = "paid"
	}
	out.ResourceLevel = a.ResourceLevel && b.ResourceLevel
	return out
}

func mapAWSAccess(isPermissionManagement, isTaggingOnly, isWrite, isList bool) string {
	switch {
	case isPermissionManagement:
		return "permissions"
	case isTaggingOnly:
		return "tagging"
	case isWrite:
		return "write"
	case isList:
		return "list"
	default:
		return "read"
	}
}

func mapAliyunAccess(operationType string) string {
	switch operationType {
	case "get":
		return "read"
	case "list":
		return "list"
	case "create":
		return "create"
	case "update":
		return "update"
	case "delete":
		return "delete"
	default:
		return "unknown"
	}
}
