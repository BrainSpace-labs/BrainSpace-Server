package server

import "strconv"

// The bar of the storage an account uses, on the storage page and in the administrator's list of accounts. It is an
// SVG whose width is an attribute: the pages' Content-Security-Policy allows no inline styles. The text next to it
// says the same, so screen readers skip the bar.

var _ = must(pages.Parse(`
{{define "usage"}}<div class="usage{{if .Full}} full{{else if .Close}} close{{end}}">
<p><span>{{.Used}}{{if .Quota}} <span class="muted">of {{.Quota}}</span>{{end}}</span><span class="muted">{{if .Quota}}{{.Share}}{{else}}no limit{{end}}</span></p>
{{if .Quota}}<svg {{progress}} aria-hidden="true" focusable="false" viewBox="0 0 100 1" preserveAspectRatio="none"><rect width="{{.Width}}" height="1"/></svg>
{{end}}</div>{{end}}
`))

// usageBar is used storage against a quota; Quota is empty without a limit. Width is the bar's, 0 to 100, while
// Share tells the real share, also above 100%.
type usageBar struct {
	Used, Quota, Share string
	Width              int
	Close, Full        bool
}

// closeToQuota is the share of the quota in percent from which the bar warns.
const closeToQuota = 90

func usageOf(used, quota int64) usageBar {
	bar := usageBar{Used: humanBytes(used)}
	if quota <= 0 {
		return bar
	}
	share := int(float64(used) / float64(quota) * 100)
	bar.Quota, bar.Share, bar.Width = humanBytes(quota), strconv.Itoa(share)+"%", min(share, 100)
	if used > 0 && share == 0 {
		bar.Share, bar.Width = "<1%", 1
	}
	bar.Full, bar.Close = used >= quota, share >= closeToQuota
	return bar
}
