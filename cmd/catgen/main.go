package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	outDir := flag.String("out", "internal/capcatalog/catalogdata", "output directory for *.json.gz")
	cloud := flag.String("cloud", "all", "aws, aliyun, or all")
	flag.Parse()

	if err := run(*outDir, *cloud, http.DefaultClient, "", "", time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "catgen: %v\n", err)
		os.Exit(1)
	}
}

// run generates catalogs. awsIndex/aliyunProducts override source URLs when non-empty
// (used by tests with httptest). fetched stamps the catalog date.
func run(outDir, cloud string, client *http.Client, awsIndex, aliyunProducts string, fetched time.Time) error {
	ctx := context.Background()
	f := NewFetcher(client, "")

	switch cloud {
	case "aws":
		return generateAWS(ctx, f, outDir, awsIndex, fetched)
	case "aliyun":
		return generateAliyun(ctx, f, outDir, aliyunProducts, fetched)
	case "all":
		if err := generateAWS(ctx, f, outDir, awsIndex, fetched); err != nil {
			return err
		}
		return generateAliyun(ctx, f, outDir, aliyunProducts, fetched)
	default:
		return fmt.Errorf("unknown -cloud %q (want aws|aliyun|all)", cloud)
	}
}

func generateAWS(ctx context.Context, f *Fetcher, outDir, indexURL string, fetched time.Time) error {
	cat, failed, attempted, err := FetchAWS(ctx, f, indexURL, fetched)
	if err != nil {
		return err
	}
	services, actions := countCatalog(cat)
	fmt.Fprintf(os.Stderr, "aws: %d services, %d actions, %d/%d failed fetches\n",
		services, actions, len(failed), attempted)
	for _, msg := range failed {
		fmt.Fprintf(os.Stderr, "  failed: %s\n", msg)
	}
	if err := CheckSafety("aws", cat, len(failed), attempted); err != nil {
		return err
	}
	return WriteCatalogAtomic(outDir, "aws", cat)
}

func generateAliyun(ctx context.Context, f *Fetcher, outDir, productsURL string, fetched time.Time) error {
	cat, failed, attempted, err := FetchAliyun(ctx, f, productsURL, fetched)
	if err != nil {
		return err
	}
	services, actions := countCatalog(cat)
	fmt.Fprintf(os.Stderr, "aliyun: %d services, %d actions, %d/%d failed products\n",
		services, actions, len(failed), attempted)
	for _, msg := range failed {
		fmt.Fprintf(os.Stderr, "  failed: %s\n", msg)
	}
	if err := CheckSafety("aliyun", cat, len(failed), attempted); err != nil {
		return err
	}
	return WriteCatalogAtomic(outDir, "aliyun", cat)
}
