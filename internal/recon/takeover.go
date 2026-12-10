package recon

import "strings"

// takeSig is a service where a CNAME to an unclaimed resource can be taken over.
// Markers are the public "no such resource" texts of each service.
// Known limit: a hand-picked list of well known services; a match is only ever "posible".
type takeSig struct {
	service  string
	suffixes []string
	marker   string
	nxdomain bool // vulnerable when the target itself no longer exists
}

var takeSigs = []takeSig{
	{"GitHub Pages", []string{"github.io"}, "There isn't a GitHub Pages site here", false},
	{"Heroku", []string{"herokuapp.com", "herokudns.com"}, "No such app", false},
	{"AWS S3", []string{"s3.amazonaws.com", "s3-website"}, "NoSuchBucket", false},
	{"Azure", []string{"azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net", "azureedge.net"}, "", true},
	{"Shopify", []string{"myshopify.com"}, "Sorry, this shop is currently unavailable", false},
	{"Fastly", []string{"fastly.net"}, "Fastly error: unknown domain", false},
	{"Surge", []string{"surge.sh"}, "project not found", false},
	{"Bitbucket", []string{"bitbucket.io"}, "Repository not found", false},
	{"Ghost", []string{"ghost.io"}, "The thing you were looking for is no longer here", false},
	{"Zendesk", []string{"zendesk.com"}, "Help Center Closed", false},
	{"Tumblr", []string{"domains.tumblr.com"}, "There's nothing here", false},
	{"Pantheon", []string{"pantheonsite.io"}, "The gods are wise", false},
	{"Readme.io", []string{"readme.io"}, "Project doesnt exist", false},
	{"Unbounce", []string{"unbouncepages.com"}, "The requested URL was not found on this server", false},
	{"Elastic Beanstalk", []string{"elasticbeanstalk.com"}, "", true},
	{"Netlify", []string{"netlify.app", "netlify.com"}, "", true},
}

// takeoverMarker returns the service whose "unclaimed" text the body contains.
func takeoverMarker(body string) string {
	for _, s := range takeSigs {
		if s.marker != "" && strings.Contains(body, s.marker) {
			return s.service
		}
	}
	return ""
}

// takeoverService returns the signature a CNAME chain points at, if any.
func takeoverService(chain []string) (takeSig, bool) {
	for _, c := range chain {
		for _, s := range takeSigs {
			for _, suf := range s.suffixes {
				if hasDomainSuffix(c, suf) || strings.Contains(c, "."+suf) {
					return s, true
				}
			}
		}
	}
	return takeSig{}, false
}
