package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultAliyunProducts = "https://api.aliyun.com/meta/v1/products.json?language=EN_US"

// aliyunProduct is one row from the products index.
type aliyunProduct struct {
	Code           string `json:"code"`
	Name           string `json:"name"`
	DefaultVersion string `json:"defaultVersion"`
}

// aliyunAPIDocs is the per-product api-docs document.
type aliyunAPIDocs struct {
	APIs map[string]aliyunAPI `json:"apis"`
	RAM  struct {
		RAMCodes []string `json:"ramCodes"`
	} `json:"ram"`
}

type aliyunAPI struct {
	SystemTags struct {
		OperationType string `json:"operationType"`
		RiskType      string `json:"riskType"`
		ChargeType    string `json:"chargeType"`
	} `json:"systemTags"`
	RAMActions []struct {
		RAMAction struct {
			Action    string          `json:"action"`
			AuthLevel string          `json:"authLevel"`
			Resources json.RawMessage `json:"resources"`
		} `json:"ramAction"`
	} `json:"ramActions"`
}

// FetchAliyun downloads the Alibaba Cloud API meta catalog.
// attempted is the number of per-product fetches (products length).
func FetchAliyun(ctx context.Context, f *Fetcher, productsURL string, fetched time.Time) (cat *Catalog, failed []string, attempted int, err error) {
	if productsURL == "" {
		productsURL = defaultAliyunProducts
	}
	body, err := f.Get(ctx, productsURL)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("aliyun products: %w", err)
	}
	var products []aliyunProduct
	if err := json.Unmarshal(body, &products); err != nil {
		return nil, nil, 0, fmt.Errorf("aliyun products decode: %w", err)
	}
	if len(products) == 0 {
		return nil, nil, 0, fmt.Errorf("aliyun products empty")
	}
	attempted = len(products)

	type result struct {
		actions []pendingAction
		failed  string
	}
	origin := aliyunOrigin(productsURL, f.BaseURL)
	results := make([]result, len(products))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, p := range products {
		wg.Add(1)
		go func(i int, p aliyunProduct) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			acts, err := fetchAliyunProduct(ctx, f, p, origin)
			if err != nil {
				results[i] = result{failed: fmt.Sprintf("%s: %v", p.Code, err)}
				return
			}
			results[i] = result{actions: acts}
		}(i, p)
	}
	wg.Wait()

	// service -> name -> action + contributing products (in encounter order)
	type svcAcc struct {
		actions  map[string]Action
		products []string // contributing product codes in first-seen order
		prodSet  map[string]struct{}
	}
	byService := map[string]*svcAcc{}
	// product code (lower) -> English name for title resolution
	productNames := map[string]string{}
	for _, p := range products {
		productNames[strings.ToLower(p.Code)] = p.Name
	}

	for i, r := range results {
		if r.failed != "" {
			failed = append(failed, r.failed)
			continue
		}
		prodCode := products[i].Code
		for _, pa := range r.actions {
			acc, ok := byService[pa.service]
			if !ok {
				acc = &svcAcc{
					actions: map[string]Action{},
					prodSet: map[string]struct{}{},
				}
				byService[pa.service] = acc
			}
			if prev, exists := acc.actions[pa.action.Name]; exists {
				acc.actions[pa.action.Name] = mergeAction(prev, pa.action)
			} else {
				acc.actions[pa.action.Name] = pa.action
			}
			if _, seen := acc.prodSet[prodCode]; !seen {
				acc.prodSet[prodCode] = struct{}{}
				acc.products = append(acc.products, prodCode)
			}
		}
	}

	services := make([]Service, 0, len(byService))
	for svc, acc := range byService {
		actions := make([]Action, 0, len(acc.actions))
		for _, a := range acc.actions {
			actions = append(actions, a)
		}
		sort.Slice(actions, func(i, j int) bool {
			return actions[i].Name < actions[j].Name
		})
		productsSorted := append([]string(nil), acc.products...)
		sort.Strings(productsSorted)
		title := aliyunServiceTitle(svc, acc.products, productNames)
		services = append(services, Service{
			Service:  svc,
			Title:    title,
			Products: productsSorted,
			Actions:  actions,
		})
	}
	sort.Slice(services, func(i, j int) bool {
		return services[i].Service < services[j].Service
	})
	sort.Strings(failed)

	cat = &Catalog{
		Cloud:    "aliyun",
		Source:   productsURL,
		Fetched:  fetched.UTC().Format("2006-01-02"),
		Services: services,
	}
	return cat, failed, attempted, nil
}

type pendingAction struct {
	service string
	action  Action
}

func fetchAliyunProduct(ctx context.Context, f *Fetcher, p aliyunProduct, origin string) ([]pendingAction, error) {
	if p.Code == "" || p.DefaultVersion == "" {
		return nil, fmt.Errorf("missing code or defaultVersion")
	}
	path := fmt.Sprintf("/meta/v1/products/%s/versions/%s/api-docs.json?language=EN_US", p.Code, p.DefaultVersion)
	url := origin + path
	body, err := f.Get(ctx, url)
	if err != nil {
		return nil, err
	}
	var doc aliyunAPIDocs
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []pendingAction
	for _, api := range doc.APIs {
		if len(api.RAMActions) == 0 {
			continue
		}
		access := mapAliyunAccess(api.SystemTags.OperationType)
		var risk, charge string
		if api.SystemTags.RiskType == "high" {
			risk = "high"
		}
		if api.SystemTags.ChargeType == "paid" {
			charge = "paid"
		}
		for _, ra := range api.RAMActions {
			raw := ra.RAMAction.Action
			if raw == "" {
				continue
			}
			svc, name := splitRAMAction(raw)
			if svc == "" || name == "" {
				continue
			}
			out = append(out, pendingAction{
				service: svc,
				action: Action{
					Name:          name,
					Access:        access,
					Risk:          risk,
					Charge:        charge,
					ResourceLevel: ra.RAMAction.AuthLevel == "resource",
				},
			})
		}
	}
	return out, nil
}

// aliyunOrigin returns the scheme://host used for api-docs fetches.
func aliyunOrigin(productsURL, baseURL string) string {
	if baseURL != "" {
		return strings.TrimRight(baseURL, "/")
	}
	if strings.HasPrefix(productsURL, "http://") || strings.HasPrefix(productsURL, "https://") {
		// Trim path/query: keep scheme://host[:port]
		rest := productsURL
		scheme := "https://"
		if strings.HasPrefix(rest, "http://") {
			scheme = "http://"
			rest = rest[len("http://"):]
		} else {
			rest = rest[len("https://"):]
		}
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i]
		}
		return scheme + rest
	}
	return "https://api.aliyun.com"
}

func splitRAMAction(raw string) (service, name string) {
	i := strings.IndexByte(raw, ':')
	if i <= 0 || i == len(raw)-1 {
		return "", ""
	}
	return strings.ToLower(raw[:i]), raw[i+1:]
}

// aliyunServiceTitle picks the English name of the product whose code equals
// the prefix (case-insensitive), else the first contributing product's name.
func aliyunServiceTitle(service string, contributing []string, names map[string]string) string {
	if n, ok := names[strings.ToLower(service)]; ok && n != "" {
		return n
	}
	for _, code := range contributing {
		if n, ok := names[strings.ToLower(code)]; ok && n != "" {
			return n
		}
	}
	return service
}
