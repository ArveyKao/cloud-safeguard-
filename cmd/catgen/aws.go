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

const defaultAWSIndex = "https://servicereference.us-east-1.amazonaws.com/"

// awsIndexEntry is one row from the AWS service reference index.
type awsIndexEntry struct {
	Service     string          `json:"service"`
	ServiceName string          `json:"serviceName"`
	URL         string          `json:"url"`
	Modified    json.RawMessage `json:"modified"`
}

// awsServiceDoc is the per-service JSON document.
type awsServiceDoc struct {
	Name    string `json:"Name"`
	Prefix  string `json:"Prefix"`
	Actions []struct {
		Name        string `json:"Name"`
		Annotations struct {
			Properties struct {
				IsList                 bool `json:"IsList"`
				IsWrite                bool `json:"IsWrite"`
				IsPermissionManagement bool `json:"IsPermissionManagement"`
				IsTaggingOnly          bool `json:"IsTaggingOnly"`
				IsDataPlane            bool `json:"IsDataPlane"`
			} `json:"Properties"`
		} `json:"Annotations"`
		Resources []json.RawMessage `json:"Resources"`
	} `json:"Actions"`
}

// FetchAWS downloads the AWS service reference catalog.
// attempted is the number of per-service fetches (index length).
func FetchAWS(ctx context.Context, f *Fetcher, indexURL string, fetched time.Time) (cat *Catalog, failed []string, attempted int, err error) {
	if indexURL == "" {
		indexURL = defaultAWSIndex
	}
	body, err := f.Get(ctx, indexURL)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("aws index: %w", err)
	}
	var index []awsIndexEntry
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, nil, 0, fmt.Errorf("aws index decode: %w", err)
	}
	if len(index) == 0 {
		return nil, nil, 0, fmt.Errorf("aws index empty")
	}
	attempted = len(index)

	type result struct {
		svc    Service
		failed string
	}
	results := make([]result, len(index))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, entry := range index {
		wg.Add(1)
		go func(i int, entry awsIndexEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			svc, err := fetchAWSService(ctx, f, entry)
			if err != nil {
				results[i] = result{failed: fmt.Sprintf("%s: %v", entry.Service, err)}
				return
			}
			results[i] = result{svc: svc}
		}(i, entry)
	}
	wg.Wait()

	byService := map[string]*Service{}
	for _, r := range results {
		if r.failed != "" {
			failed = append(failed, r.failed)
			continue
		}
		if r.svc.Service == "" {
			continue
		}
		existing, ok := byService[r.svc.Service]
		if !ok {
			cp := r.svc
			byService[r.svc.Service] = &cp
			continue
		}
		mergeServiceActions(existing, r.svc)
	}

	services := make([]Service, 0, len(byService))
	for _, s := range byService {
		sort.Slice(s.Actions, func(i, j int) bool {
			return s.Actions[i].Name < s.Actions[j].Name
		})
		services = append(services, *s)
	}
	sort.Slice(services, func(i, j int) bool {
		return services[i].Service < services[j].Service
	})
	sort.Strings(failed)

	cat = &Catalog{
		Cloud:    "aws",
		Source:   indexURL,
		Fetched:  fetched.UTC().Format("2006-01-02"),
		Services: services,
	}
	return cat, failed, attempted, nil
}

func fetchAWSService(ctx context.Context, f *Fetcher, entry awsIndexEntry) (Service, error) {
	body, err := f.Get(ctx, entry.URL)
	if err != nil {
		return Service{}, err
	}
	var doc awsServiceDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return Service{}, fmt.Errorf("decode: %w", err)
	}
	// IAM prefix is the index service field (authoritative over doc.Prefix).
	prefix := strings.ToLower(entry.Service)
	title := entry.ServiceName
	if title == "" {
		title = doc.Name
	}
	actions := make([]Action, 0, len(doc.Actions))
	seen := map[string]Action{}
	for _, a := range doc.Actions {
		name := a.Name
		if name == "" {
			continue
		}
		// Strip service: prefix if present.
		if i := strings.IndexByte(name, ':'); i >= 0 {
			name = name[i+1:]
		}
		act := Action{
			Name: name,
			Access: mapAWSAccess(
				a.Annotations.Properties.IsPermissionManagement,
				a.Annotations.Properties.IsTaggingOnly,
				a.Annotations.Properties.IsWrite,
				a.Annotations.Properties.IsList,
			),
			ResourceLevel: len(a.Resources) > 0,
		}
		if prev, ok := seen[name]; ok {
			seen[name] = mergeAction(prev, act)
		} else {
			seen[name] = act
		}
	}
	for _, act := range seen {
		actions = append(actions, act)
	}
	sort.Slice(actions, func(i, j int) bool {
		return actions[i].Name < actions[j].Name
	})
	return Service{
		Service: prefix,
		Title:   title,
		Actions: actions,
	}, nil
}

func mergeServiceActions(dst *Service, src Service) {
	byName := map[string]Action{}
	for _, a := range dst.Actions {
		byName[a.Name] = a
	}
	for _, a := range src.Actions {
		if prev, ok := byName[a.Name]; ok {
			byName[a.Name] = mergeAction(prev, a)
		} else {
			byName[a.Name] = a
		}
	}
	dst.Actions = dst.Actions[:0]
	for _, a := range byName {
		dst.Actions = append(dst.Actions, a)
	}
	if dst.Title == "" {
		dst.Title = src.Title
	}
	// Merge products (aliyun).
	prodSet := map[string]struct{}{}
	for _, p := range dst.Products {
		prodSet[p] = struct{}{}
	}
	for _, p := range src.Products {
		prodSet[p] = struct{}{}
	}
	if len(prodSet) > 0 {
		dst.Products = dst.Products[:0]
		for p := range prodSet {
			dst.Products = append(dst.Products, p)
		}
		sort.Strings(dst.Products)
	}
}
