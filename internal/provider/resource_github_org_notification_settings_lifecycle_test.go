package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeGithubNotificationSettingsBackend stands in for the org notification
// settings API. The real handler builds a DynamoDB update expression that sets
// only the fields a request sends non-empty, so an omitted field keeps its
// stored value — which is what makes an omitted threat_intel block mean "leave
// the organization's setting alone". This fake reproduces exactly that rule.
type fakeGithubNotificationSettingsBackend struct {
	mu     sync.Mutex
	stored map[string]any
	writes int
	// profileWrites counts writes that carried notificationChannels, and ids
	// numbers the profile ids this fake assigns.
	profileWrites int
	ids           int
}

func newFakeGithubNotificationSettingsBackend(seed map[string]any) *fakeGithubNotificationSettingsBackend {
	stored := map[string]any{}
	for key, value := range seed {
		stored[key] = value
	}
	return &fakeGithubNotificationSettingsBackend{stored: stored}
}

func (b *fakeGithubNotificationSettingsBackend) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Path: /v1/github/{owner}/actions/runs/notification-settings
	if !strings.HasSuffix(req.URL.Path, "/actions/runs/notification-settings") {
		http.Error(w, "unexpected path: "+req.URL.Path, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	b.mu.Lock()
	defer b.mu.Unlock()

	switch req.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(b.stored)

	case http.MethodPost:
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		var incoming map[string]any
		if err := json.Unmarshal(body, &incoming); err != nil {
			http.Error(w, "unparseable body", http.StatusBadRequest)
			return
		}

		// Like the real handler, reject the whole write when a profile names an
		// event the API does not accept on profiles.
		if profiles, ok := incoming["notificationChannels"].([]any); ok {
			for i, p := range profiles {
				profile, _ := p.(map[string]any)
				events, _ := profile["events"].([]any)
				for _, event := range events {
					if name, _ := event.(string); !apiProfileEvents[name] {
						w.WriteHeader(http.StatusBadRequest)
						fmt.Fprintf(w, `{"message":"notification channel %d: unknown event %q"}`, i+1, name)
						return
					}
				}
			}
		}

		b.writes++
		for key, value := range incoming {
			if text, ok := value.(string); ok && text == "" {
				continue
			}
			b.stored[key] = value
		}

		// Like the real handler, a profile list replaces the stored one, and
		// new profiles get an id and an explicit "off" threat intel level.
		if _, ok := incoming["notificationChannels"]; ok {
			b.profileWrites++
			profiles, _ := b.stored["notificationChannels"].([]any)
			for _, p := range profiles {
				profile, _ := p.(map[string]any)
				if id, _ := profile["id"].(string); id == "" {
					b.ids++
					profile["id"] = fmt.Sprintf("profile-%d", b.ids)
				}
				if level, _ := profile["orgThreatIntelLevel"].(string); level == "" {
					profile["orgThreatIntelLevel"] = "off"
				}
			}
		}

		fmt.Fprint(w, `{}`)

	default:
		http.Error(w, "unexpected method "+req.Method, http.StatusMethodNotAllowed)
	}
}

func (b *fakeGithubNotificationSettingsBackend) storedString(key string) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	text, _ := b.stored[key].(string)
	return text
}

func testAccGithubOrgNotificationSettings(t *testing.T, backend *fakeGithubNotificationSettingsBackend, steps ...resource.TestStep) {
	t.Helper()

	tfPath := os.Getenv("TF_ACC_TERRAFORM_PATH")
	if tfPath == "" {
		found, err := exec.LookPath("terraform")
		if err != nil {
			t.Skip("terraform CLI not found in PATH; set TF_ACC_TERRAFORM_PATH to run this test")
		}
		tfPath = found
	}

	server := httptest.NewServer(backend)
	t.Cleanup(server.Close)

	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", tfPath)
	t.Setenv("STEP_SECURITY_API_BASE_URL", server.URL)
	t.Setenv("STEP_SECURITY_API_KEY", "test-key")
	t.Setenv("STEP_SECURITY_CUSTOMER", "tf-acc-test")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

// testAccGithubOrgNotificationSettingsSteps is testAccGithubOrgNotificationSettings
// for steps that pick their own provider, such as a released version.
func testAccGithubOrgNotificationSettingsSteps(t *testing.T, backend *fakeGithubNotificationSettingsBackend, steps ...resource.TestStep) {
	t.Helper()

	tfPath := os.Getenv("TF_ACC_TERRAFORM_PATH")
	if tfPath == "" {
		found, err := exec.LookPath("terraform")
		if err != nil {
			t.Skip("terraform CLI not found in PATH; set TF_ACC_TERRAFORM_PATH to run this test")
		}
		tfPath = found
	}

	server := httptest.NewServer(backend)
	t.Cleanup(server.Close)

	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", tfPath)
	t.Setenv("STEP_SECURITY_API_BASE_URL", server.URL)
	t.Setenv("STEP_SECURITY_API_KEY", "test-key")
	t.Setenv("STEP_SECURITY_CUSTOMER", "tf-acc-test")

	resource.Test(t, resource.TestCase{Steps: steps})
}

// githubOrgNotificationSettingsFixture renders the resource with an optional
// threat_intel block, so the omitted case exercises the same configuration
// otherwise.
func githubOrgNotificationSettingsFixture(threatIntel string) string {
	return fmt.Sprintf(`
resource "stepsecurity_github_org_notification_settings" "test" {
  owner = "step-terraform-tests"

  notification_channels = {
    email = "security@example.com"
  }

  notification_events = {
    domain_blocked          = true
    new_endpoint_discovered = true
  }
%s
}
`, threatIntel)
}

// TestAccGithubOrgNotificationSettingsThreatIntel writes a granularity and checks
// both what reaches the API and that the plan settles.
func TestAccGithubOrgNotificationSettingsThreatIntel(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = true
    level   = "name"
  }
`),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "name"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "name" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want %q", got, "name")
				}
				// The per-source flags predate the level and are mirrored from the
				// same on/off, so backend paths that still read them agree.
				for _, key := range []string{
					"notifyForCompromisedNPMInPR",
					"notifyForCompromisedPyPIInPR",
					"notifyForCompromisedActionInWorkflow",
				} {
					if got := backend.storedString(key); got != "true" {
						return fmt.Errorf("%s = %q, want %q", key, got, "true")
					}
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelDisabled pins the opt-out
// behaviour: disabling has to write the explicit "off", because an empty level
// reads back as notifying about everything. The configured level also has to
// survive, since a disabled org has no stored granularity.
func TestAccGithubOrgNotificationSettingsThreatIntelDisabled(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = false
    level   = "version"
  }
`),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "false"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "version"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "off" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want %q", got, "off")
				}
				if got := backend.storedString("notifyForCompromisedNPMInPR"); got != "false" {
					return fmt.Errorf("notifyForCompromisedNPMInPR = %q, want %q", got, "false")
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelOmittedAdopts covers the
// existing configurations that predate this attribute: omitting the block must
// leave the organization's setting untouched and adopt it into state, not
// overwrite it.
func TestAccGithubOrgNotificationSettingsThreatIntelOmittedAdopts(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"orgThreatIntelLevel":         "version",
		"notifyForCompromisedNPMInPR": "true",
	})

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(""),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "version"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "version" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want it left at %q", got, "version")
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelOmittedDefaultsOptOut checks the
// same omitted case against an organization that never configured threat intel:
// the backend notifies about everything, and state has to say so.
func TestAccGithubOrgNotificationSettingsThreatIntelOmittedDefaultsOptOut(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(""),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "all"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want it left unset", got)
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelUpdate changes the granularity
// and then turns it off.
func TestAccGithubOrgNotificationSettingsThreatIntelUpdate(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = true
    level   = "all"
  }
`),
		},
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = true
    level   = "version"
  }
`),
			Check: resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "version"),
		},
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = false
  }
`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "false"),
				func(*terraform.State) error {
					if got := backend.storedString("orgThreatIntelLevel"); got != "off" {
						return fmt.Errorf("orgThreatIntelLevel = %q, want %q", got, "off")
					}
					return nil
				},
			),
		},
	)
}

// TestAccGithubOrgNotificationSettingsImportConsoleOrg imports an org set up in
// the console, which stores "empty" for a cleared channel and no Slack method
// until OAuth is configured, and checks that the plan stays empty and that
// clearing a channel still reaches the backend.
func TestAccGithubOrgNotificationSettingsImportConsoleOrg(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"email":                        "security@example.com",
		"slackWebhookURL":              "empty",
		"teamsWebhookURL":              "empty",
		"notifyWhenDomainBlocked":      "true",
		"notifyWhenEndpointDiscovered": "true",
		"orgThreatIntelLevel":          "off",
	})

	config := githubOrgNotificationSettingsFixture("")
	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config:             config,
			ResourceName:       "stepsecurity_github_org_notification_settings.test",
			ImportState:        true,
			ImportStateId:      "step-terraform-tests",
			ImportStatePersist: true,
		},
		resource.TestStep{
			Config:   config,
			PlanOnly: true,
		},
		resource.TestStep{
			Config: strings.Replace(config, `email = "security@example.com"`, `slack_webhook_url = "https://hooks.slack.com/x"`, 1),
			Check: func(*terraform.State) error {
				if got := backend.storedString("email"); got != "empty" {
					return fmt.Errorf("email = %q, want the cleared value %q", got, "empty")
				}
				if got := backend.storedString("slackNotificationMethod"); got != "webhook" {
					return fmt.Errorf("slackNotificationMethod = %q, want %q", got, "webhook")
				}
				return nil
			},
		},
	)
}

// TestAccGithubOrgNotificationSettingsLegacyBlankChannels refreshes an org
// written by earlier provider versions, which stored " " for every cleared
// channel and for the Slack method on destroy, and checks the plan stays empty.
func TestAccGithubOrgNotificationSettingsLegacyBlankChannels(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"email":                        "security@example.com",
		"slackWebhookURL":              " ",
		"teamsWebhookURL":              " ",
		"slackChannelID":               " ",
		"slackNotificationMethod":      " ",
		"notifyWhenDomainBlocked":      "true",
		"notifyWhenEndpointDiscovered": "true",
		"orgThreatIntelLevel":          "off",
	})

	config := githubOrgNotificationSettingsFixture("")
	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config:             config,
			ResourceName:       "stepsecurity_github_org_notification_settings.test",
			ImportState:        true,
			ImportStateId:      "step-terraform-tests",
			ImportStatePersist: true,
		},
		resource.TestStep{
			Config:   config,
			PlanOnly: true,
		},
	)
}

// TestAccGithubOrgNotificationSettingsLegacyClearSpellings keeps configurations
// that spelled a cleared channel the way earlier provider versions needed (" "
// or "empty", and an empty Slack method) planning clean, and checks the channel
// still reaches the backend as cleared.
func TestAccGithubOrgNotificationSettingsLegacyClearSpellings(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"slackWebhookURL": "https://hooks.slack.com/old",
	})

	config := `
resource "stepsecurity_github_org_notification_settings" "test" {
  owner = "step-terraform-tests"

  notification_channels = {
    email                     = "security@example.com"
    slack_webhook_url         = " "
    teams_webhook_url         = "empty"
    slack_notification_method = ""
  }

  notification_events = {
    domain_blocked = true
  }
}
`
	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: config,
			Check: func(*terraform.State) error {
				for _, key := range []string{"slackWebhookURL", "teamsWebhookURL", "slackChannelID"} {
					if got := backend.storedString(key); got != "empty" {
						return fmt.Errorf("%s = %q, want the cleared value %q", key, got, "empty")
					}
				}
				return nil
			},
		},
		resource.TestStep{
			Config:   config,
			PlanOnly: true,
		},
	)
}

// githubOrgNotificationSettingsReleasedProvider is the last release that wrote
// " " for cleared channels.
var githubOrgNotificationSettingsReleasedProvider = map[string]resource.ExternalProvider{
	"stepsecurity": {Source: "step-security/stepsecurity", VersionConstraint: "0.0.46"},
}

// TestAccGithubOrgNotificationSettingsUpgradeFromRelease applies with the last
// release, which stored " " for every channel left to its default, and checks
// that this version plans no changes for that state, before and after an apply.
func TestAccGithubOrgNotificationSettingsUpgradeFromRelease(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)
	config := githubOrgNotificationSettingsFixture("")

	testAccGithubOrgNotificationSettingsSteps(t, backend,
		resource.TestStep{
			ExternalProviders: githubOrgNotificationSettingsReleasedProvider,
			Config:            config,
			Check: func(*terraform.State) error {
				if got := backend.storedString("slackWebhookURL"); got != " " {
					return fmt.Errorf("released provider stored slackWebhookURL = %q, want %q", got, " ")
				}
				return nil
			},
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   config,
			PlanOnly:                 true,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   strings.Replace(config, "domain_blocked          = true", "domain_blocked          = false", 1),
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   strings.Replace(config, "domain_blocked          = true", "domain_blocked          = false", 1),
			PlanOnly:                 true,
		},
	)
}

// githubOrgNotificationSettingsAddedToggles maps the notification_events
// toggles added in schema version 3 to the API fields they write.
var githubOrgNotificationSettingsAddedToggles = map[string]string{
	"pat_revocation":               "notifyForPATRevocation",
	"pat_abuse_detected":           "notifyForPATAbuseDetection",
	"malicious_file_detected":      "notifyForMaliciousFileDetection",
	"secret_exfiltration_detected": "notifyForSecretExfilDetection",
}

// githubOrgNotificationSettingsAddedTogglesFixture sets every toggle added in
// schema version 3 to value.
func githubOrgNotificationSettingsAddedTogglesFixture(value bool) string {
	return fmt.Sprintf(`
resource "stepsecurity_github_org_notification_settings" "test" {
  owner = "step-terraform-tests"

  notification_channels = {
    email = "security@example.com"
  }

  notification_events = {
    domain_blocked               = true
    pat_revocation               = %[1]t
    pat_abuse_detected           = %[1]t
    malicious_file_detected      = %[1]t
    secret_exfiltration_detected = %[1]t
  }
}
`, value)
}

// checkGithubOrgNotificationSettingsAddedToggles checks both state and what
// reached the API for every toggle added in schema version 3.
func checkGithubOrgNotificationSettingsAddedToggles(backend *fakeGithubNotificationSettingsBackend, value bool) resource.TestCheckFunc {
	want := fmt.Sprintf("%t", value)
	checks := []resource.TestCheckFunc{}
	for name, apiName := range githubOrgNotificationSettingsAddedToggles {
		checks = append(checks, resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "notification_events."+name, want))
		apiName := apiName
		checks = append(checks, func(*terraform.State) error {
			if got := backend.storedString(apiName); got != want {
				return fmt.Errorf("%s = %q, want %q", apiName, got, want)
			}
			return nil
		})
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// TestAccGithubOrgNotificationSettingsAddedToggles switches the revocation
// digest, token abuse, malicious file and secret exfiltration toggles on and
// off, checking what reaches the API and that the plan settles each time.
func TestAccGithubOrgNotificationSettingsAddedToggles(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsAddedTogglesFixture(true),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, true),
		},
		resource.TestStep{
			Config:   githubOrgNotificationSettingsAddedTogglesFixture(true),
			PlanOnly: true,
		},
		resource.TestStep{
			Config: githubOrgNotificationSettingsAddedTogglesFixture(false),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, false),
		},
	)
}

// TestAccGithubOrgNotificationSettingsAddedTogglesOmitted leaves the added
// toggles out of the configuration: they default to false and are written as
// "false", replacing whatever was switched on in the console.
func TestAccGithubOrgNotificationSettingsAddedTogglesOmitted(t *testing.T) {
	seed := map[string]any{}
	for _, apiName := range githubOrgNotificationSettingsAddedToggles {
		seed[apiName] = "true"
	}
	backend := newFakeGithubNotificationSettingsBackend(seed)

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(""),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, false),
		},
		resource.TestStep{
			Config:   githubOrgNotificationSettingsFixture(""),
			PlanOnly: true,
		},
	)
}

// TestAccGithubOrgNotificationSettingsAddedTogglesDestroy checks that the
// destroy at the end of the test writes "false" for every added toggle.
func TestAccGithubOrgNotificationSettingsAddedTogglesDestroy(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsAddedTogglesFixture(true),
		Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, true),
	})

	for _, apiName := range githubOrgNotificationSettingsAddedToggles {
		if got := backend.storedString(apiName); got != "false" {
			t.Errorf("after destroy %s = %q, want %q", apiName, got, "false")
		}
	}
}

// githubOrgNotificationSettingsSchemaV2Provider is the last release with
// schema version 2, before the toggles added in version 3.
var githubOrgNotificationSettingsSchemaV2Provider = map[string]resource.ExternalProvider{
	"stepsecurity": {Source: "step-security/stepsecurity", VersionConstraint: "0.0.52"},
}

// TestAccGithubOrgNotificationSettingsUpgradeFromSchemaV2 applies with the last
// release before the added toggles and checks that this version plans no
// changes for that state, then that the toggles can be switched on.
func TestAccGithubOrgNotificationSettingsUpgradeFromSchemaV2(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)
	config := githubOrgNotificationSettingsFixture("")

	testAccGithubOrgNotificationSettingsSteps(t, backend,
		resource.TestStep{
			ExternalProviders: githubOrgNotificationSettingsSchemaV2Provider,
			Config:            config,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   config,
			PlanOnly:                 true,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   githubOrgNotificationSettingsAddedTogglesFixture(true),
			Check:                    checkGithubOrgNotificationSettingsAddedToggles(backend, true),
		},
	)
}
