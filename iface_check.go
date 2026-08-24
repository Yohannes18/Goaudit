//go:build ignore

package main

import (
	"github.com/yohannes18/goaudit/internal/modules/apiscanner"
	"github.com/yohannes18/goaudit/internal/modules/dirscan"
	"github.com/yohannes18/goaudit/internal/modules/portscan"
	"github.com/yohannes18/goaudit/internal/modules/recon"
	"github.com/yohannes18/goaudit/internal/modules/vulncheck"
	"github.com/yohannes18/goaudit/internal/modules/webprobe"
	"github.com/yohannes18/goaudit/internal/modules/crawler"
	"github.com/yohannes18/goaudit/plugins"
)

var _ plugins.Module = &recon.ReconModule{}
var _ plugins.Module = &portscan.PortscanModule{}
var _ plugins.Module = &vulncheck.VulncheckModule{}
var _ plugins.Module = &webprobe.WebprobeModule{}
var _ plugins.Module = &dirscan.DirscanModule{}
var _ plugins.Module = &apiscanner.APIScannerModule{}
var _ plugins.Module = &crawler.CrawlerModule{}

func main() {}
