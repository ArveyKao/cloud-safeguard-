package main

import "fmt"

// Safety floors — overridable in tests to exercise both refuse and success paths.
var (
	awsMinServices    = 400
	awsMinActions     = 15000
	aliyunMinServices = 250
	aliyunMinActions  = 8000
	maxErrorRate      = 0.05
)

// CatalogCounts summarizes a catalog for the safety check and stderr report.
type CatalogCounts struct {
	Services int
	Actions  int
	Failed   int
	Total    int // index entries attempted (services or products)
}

func countCatalog(cat *Catalog) (services, actions int) {
	if cat == nil {
		return 0, 0
	}
	services = len(cat.Services)
	for _, s := range cat.Services {
		actions += len(s.Actions)
	}
	return services, actions
}

// CheckSafety refuses (non-nil error) when floors or error rate are violated.
// total is the number of per-service/product fetches attempted; failed is how many failed.
func CheckSafety(cloud string, cat *Catalog, failed, total int) error {
	services, actions := countCatalog(cat)
	if total > 0 {
		rate := float64(failed) / float64(total)
		if rate > maxErrorRate {
			return fmt.Errorf("%s: fetch error rate %.1f%% (%d/%d) exceeds %.0f%% floor",
				cloud, rate*100, failed, total, maxErrorRate*100)
		}
	}
	switch cloud {
	case "aws":
		if services < awsMinServices {
			return fmt.Errorf("aws: %d services < floor %d", services, awsMinServices)
		}
		if actions < awsMinActions {
			return fmt.Errorf("aws: %d actions < floor %d", actions, awsMinActions)
		}
	case "aliyun":
		if services < aliyunMinServices {
			return fmt.Errorf("aliyun: %d services < floor %d", services, aliyunMinServices)
		}
		if actions < aliyunMinActions {
			return fmt.Errorf("aliyun: %d actions < floor %d", actions, aliyunMinActions)
		}
	}
	return nil
}
