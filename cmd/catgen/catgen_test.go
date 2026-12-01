package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFetchAWSAndDeterminism(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" || r.URL.Path == "":
			idx := []map[string]string{
				{"service": "ec2", "serviceName": "Amazon EC2", "url": srvURL + "/ec2.json", "modified": "2024-01-01"},
				{"service": "s3", "serviceName": "Amazon S3", "url": srvURL + "/s3.json", "modified": "2024-01-01"},
			}
			_ = json.NewEncoder(w).Encode(idx)
		case strings.HasSuffix(r.URL.Path, "/ec2.json"):
			_, _ = w.Write([]byte(`{
				"Name":"Amazon EC2","Prefix":"ec2",
				"Actions":[
					{"Name":"DescribeInstances","Annotations":{"Properties":{"IsList":true}},"Resources":[{"Arn":"x"}]},
					{"Name":"RunInstances","Annotations":{"Properties":{"IsWrite":true}},"Resources":[{"Arn":"x"}]},
					{"Name":"CreateTags","Annotations":{"Properties":{"IsTaggingOnly":true}},"Resources":[]},
					{"Name":"CreateRole","Annotations":{"Properties":{"IsPermissionManagement":true}},"Resources":[{"Arn":"x"}]}
				]
			}`))
		case strings.HasSuffix(r.URL.Path, "/s3.json"):
			_, _ = w.Write([]byte(`{
				"Name":"Amazon S3","Prefix":"s3",
				"Actions":[
					{"Name":"GetObject","Annotations":{"Properties":{}},"Resources":[{"Arn":"x"}]},
					{"Name":"ListBucket","Annotations":{"Properties":{"IsList":true}},"Resources":[]}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	prevSvc, prevAct := awsMinServices, awsMinActions
	awsMinServices, awsMinActions = 1, 1
	defer func() { awsMinServices, awsMinActions = prevSvc, prevAct }()

	f := NewFetcher(srv.Client(), "")
	fetched := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	cat, failed, attempted, err := FetchAWS(context.Background(), f, srv.URL+"/", fetched)
	if err != nil {
		t.Fatal(err)
	}
	if attempted != 2 || len(failed) != 0 {
		t.Fatalf("attempted=%d failed=%v", attempted, failed)
	}
	if len(cat.Services) != 2 {
		t.Fatalf("services=%d", len(cat.Services))
	}
	if cat.Services[0].Service != "ec2" || cat.Services[1].Service != "s3" {
		t.Fatalf("unsorted or wrong services: %+v", cat.Services)
	}
	ec2 := cat.Services[0]
	if ec2.Title != "Amazon EC2" {
		t.Errorf("title=%q", ec2.Title)
	}
	byName := map[string]Action{}
	for _, a := range ec2.Actions {
		byName[a.Name] = a
	}
	if byName["DescribeInstances"].Access != "list" || !byName["DescribeInstances"].ResourceLevel {
		t.Errorf("DescribeInstances=%+v", byName["DescribeInstances"])
	}
	if byName["RunInstances"].Access != "write" {
		t.Errorf("RunInstances=%+v", byName["RunInstances"])
	}
	if byName["CreateTags"].Access != "tagging" || byName["CreateTags"].ResourceLevel {
		t.Errorf("CreateTags=%+v", byName["CreateTags"])
	}
	if byName["CreateRole"].Access != "permissions" {
		t.Errorf("CreateRole=%+v", byName["CreateRole"])
	}
	s3 := cat.Services[1]
	s3by := map[string]Action{}
	for _, a := range s3.Actions {
		s3by[a.Name] = a
	}
	if s3by["GetObject"].Access != "read" {
		t.Errorf("GetObject access=%q", s3by["GetObject"].Access)
	}

	gz1, err := EncodeCatalogGZ(cat)
	if err != nil {
		t.Fatal(err)
	}
	gz2, err := EncodeCatalogGZ(cat)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gz1, gz2) {
		t.Fatal("two EncodeCatalogGZ runs produced different bytes")
	}

	dir := t.TempDir()
	if err := CheckSafety("aws", cat, len(failed), attempted); err != nil {
		t.Fatal(err)
	}
	if err := WriteCatalogAtomic(dir, "aws", cat); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "aws.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, gz1) {
		t.Fatal("written file differs from EncodeCatalogGZ")
	}
}

func TestFetchAliyunMergeSkipTitle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/products.json"):
			_, _ = w.Write([]byte(`[
				{"code":"Ecs","name":"Elastic Compute Service","defaultVersion":"2014-05-26"},
				{"code":"Vpc","name":"Virtual Private Cloud","defaultVersion":"2016-04-28"},
				{"code":"Broken","name":"Broken Product","defaultVersion":"2020-01-01"}
			]`))
		case strings.Contains(r.URL.Path, "/products/Ecs/"):
			_, _ = w.Write([]byte(`{
				"apis":{
					"DescribeInstances":{
						"systemTags":{"operationType":"list","riskType":"high","chargeType":"paid"},
						"ramActions":[{"ramAction":{"action":"ecs:DescribeInstances","authLevel":"resource"}}]
					},
					"CreateInstance":{
						"systemTags":{"operationType":"create"},
						"ramActions":[
							{"ramAction":{"action":"ecs:RunInstances","authLevel":"resource"}},
							{"ramAction":{"action":"vpc:CreateVSwitch","authLevel":"resource"}}
						]
					},
					"NoRAM":{
						"systemTags":{"operationType":"get"},
						"ramActions":[]
					}
				}
			}`))
		case strings.Contains(r.URL.Path, "/products/Vpc/"):
			// Same ecs:DescribeInstances with weaker access and resource_level false → merge.
			_, _ = w.Write([]byte(`{
				"apis":{
					"DescribeInstances":{
						"systemTags":{"operationType":"get"},
						"ramActions":[{"ramAction":{"action":"ecs:DescribeInstances","authLevel":"service"}}]
					},
					"DeleteVSwitch":{
						"systemTags":{"operationType":"delete"},
						"ramActions":[{"ramAction":{"action":"vpc:DeleteVSwitch","authLevel":"resource"}}]
					}
				}
			}`))
		case strings.Contains(r.URL.Path, "/products/Broken/"):
			http.Error(w, "gone", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prevSvc, prevAct := aliyunMinServices, aliyunMinActions
	prevRate := maxErrorRate
	aliyunMinServices, aliyunMinActions = 1, 1
	maxErrorRate = 0.5 // 1/3 failures allowed
	defer func() {
		aliyunMinServices, aliyunMinActions = prevSvc, prevAct
		maxErrorRate = prevRate
	}()

	f := NewFetcher(srv.Client(), "")
	productsURL := srv.URL + "/meta/v1/products.json?language=EN_US"
	fetched := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	cat, failed, attempted, err := FetchAliyun(context.Background(), f, productsURL, fetched)
	if err != nil {
		t.Fatal(err)
	}
	if attempted != 3 {
		t.Fatalf("attempted=%d", attempted)
	}
	if len(failed) != 1 || !strings.Contains(failed[0], "Broken") {
		t.Fatalf("failed=%v", failed)
	}

	bySvc := map[string]Service{}
	for _, s := range cat.Services {
		bySvc[s.Service] = s
	}
	ecs, ok := bySvc["ecs"]
	if !ok {
		t.Fatal("missing ecs service")
	}
	if ecs.Title != "Elastic Compute Service" {
		t.Errorf("ecs title=%q", ecs.Title)
	}
	if len(ecs.Products) < 1 {
		t.Errorf("ecs products=%v", ecs.Products)
	}
	ecsActs := map[string]Action{}
	for _, a := range ecs.Actions {
		ecsActs[a.Name] = a
	}
	di := ecsActs["DescribeInstances"]
	if di.Access != "read" { // read > list per danger order
		t.Errorf("DescribeInstances access=%q want read", di.Access)
	}
	if di.Risk != "high" || di.Charge != "paid" {
		t.Errorf("DescribeInstances risk/charge=%q/%q", di.Risk, di.Charge)
	}
	if di.ResourceLevel {
		t.Errorf("resource_level should be false after merge with service-level")
	}
	if ecsActs["RunInstances"].Access != "create" {
		t.Errorf("RunInstances=%+v", ecsActs["RunInstances"])
	}

	vpc := bySvc["vpc"]
	if vpc.Title != "Virtual Private Cloud" {
		t.Errorf("vpc title=%q", vpc.Title)
	}
	vpcActs := map[string]Action{}
	for _, a := range vpc.Actions {
		vpcActs[a.Name] = a
	}
	if vpcActs["CreateVSwitch"].Access != "create" {
		t.Errorf("CreateVSwitch=%+v", vpcActs["CreateVSwitch"])
	}
	if vpcActs["DeleteVSwitch"].Access != "delete" {
		t.Errorf("DeleteVSwitch=%+v", vpcActs["DeleteVSwitch"])
	}

	gz1, _ := EncodeCatalogGZ(cat)
	gz2, _ := EncodeCatalogGZ(cat)
	if !bytes.Equal(gz1, gz2) {
		t.Fatal("aliyun gzip not deterministic")
	}
}

func TestSafetyFloorRefuses(t *testing.T) {
	cat := &Catalog{
		Cloud: "aws",
		Services: []Service{
			{Service: "ec2", Actions: []Action{{Name: "A", Access: "read"}}},
		},
	}
	if err := CheckSafety("aws", cat, 0, 1); err == nil {
		t.Fatal("expected refusal under default AWS floors")
	}
	prev := awsMinServices
	awsMinServices = 1
	awsMinActions = 1
	defer func() {
		awsMinServices = prev
		awsMinActions = 15000
	}()
	if err := CheckSafety("aws", cat, 0, 1); err != nil {
		t.Fatalf("expected success with lowered floors: %v", err)
	}
	// Error rate > 5%.
	if err := CheckSafety("aws", cat, 1, 10); err == nil {
		t.Fatal("expected error-rate refusal")
	}
}

func TestSkippedAPIsWithoutRAM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "products.json") {
			_, _ = w.Write([]byte(`[{"code":"Only","name":"Only Product","defaultVersion":"1"}]`))
			return
		}
		_, _ = w.Write([]byte(`{
			"apis":{
				"SkipMe":{"systemTags":{"operationType":"get"},"ramActions":[]},
				"KeepMe":{"systemTags":{"operationType":"get"},"ramActions":[{"ramAction":{"action":"only:GetThing","authLevel":"resource"}}]}
			}
		}`))
	}))
	defer srv.Close()

	f := NewFetcher(srv.Client(), "")
	cat, failed, _, err := FetchAliyun(context.Background(), f, srv.URL+"/meta/v1/products.json?language=EN_US", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 0 {
		t.Fatalf("failed=%v", failed)
	}
	if len(cat.Services) != 1 || len(cat.Services[0].Actions) != 1 {
		t.Fatalf("got %+v", cat.Services)
	}
	if cat.Services[0].Actions[0].Name != "GetThing" {
		t.Fatalf("action=%+v", cat.Services[0].Actions[0])
	}
}

func TestRunWritesNothingOnSafetyFail(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "" {
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"service": "ec2", "serviceName": "EC2", "url": srvURL + "/ec2.json"},
			})
			return
		}
		_, _ = w.Write([]byte(`{"Name":"EC2","Actions":[{"Name":"A","Annotations":{"Properties":{}},"Resources":[]}]}`))
	}))
	defer srv.Close()
	srvURL = srv.URL

	dir := t.TempDir()
	// Default floors should refuse.
	err := run(dir, "aws", srv.Client(), srv.URL+"/", "", time.Now())
	if err == nil {
		t.Fatal("expected safety error")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json.gz") {
			t.Fatalf("wrote %s despite safety failure", e.Name())
		}
	}
}
