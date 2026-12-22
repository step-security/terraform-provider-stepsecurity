package provider

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func githubRunPolicyActionSourcesFixture(isDryRun bool, extra string) string {
	return fmt.Sprintf(`
resource "stepsecurity_github_run_policy" "test" {
  owner     = "step-terraform-tests"
  name      = "action-sources"
  all_repos = true

  policy_config = {
    owner                = "step-terraform-tests"
    name                 = "action-sources"
    enable_action_policy = true
    allowed_actions      = { "actions/checkout" = "allow" }
    is_dry_run           = %t
%s
  }
}

data "stepsecurity_github_run_policies" "test" {
  owner      = "step-terraform-tests"
  depends_on = [stepsecurity_github_run_policy.test]
}
`, isDryRun, extra)
}

// expectActionSources compares the JSON the backend stored, so a field that was sent as
// false and one that was not sent at all are told apart.
func expectActionSources(backend *fakeRunPolicyBackend, want map[string]bool) func() error {
	return func() error {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		if len(backend.stored) != 1 {
			return fmt.Errorf("backend holds %d policies, want 1", len(backend.stored))
		}
		for _, policy := range backend.stored {
			raw, err := json.Marshal(policy.PolicyConfig)
			if err != nil {
				return err
			}
			var stored map[string]any
			if err := json.Unmarshal(raw, &stored); err != nil {
				return err
			}
			for _, key := range []string{"allow_maintained_actions", "allow_internal_actions", "check_nested_actions"} {
				got, sent := stored[key]
				wantValue, wantSent := want[key]
				if sent != wantSent || (sent && got != wantValue) {
					return fmt.Errorf("backend %s = %v (sent %t), want %v (sent %t)", key, got, sent, wantValue, wantSent)
				}
			}
		}
		return nil
	}
}

func importRunPolicyID(backend *fakeRunPolicyBackend) resource.ImportStateIdFunc {
	return func(_ *terraform.State) (string, error) {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		for id, policy := range backend.stored {
			return policy.Owner + "/" + id, nil
		}
		return "", fmt.Errorf("backend holds no policy")
	}
}

// TestAccGithubRunPolicyActionSourcesLifecycle covers check_nested_actions as unset, true,
// false and unset again, with the plan settled after every step and an unrelated update
// carrying the values through the full-replace PUT.
func TestAccGithubRunPolicyActionSourcesLifecycle(t *testing.T) {
	backend := newFakeRunPolicyBackend()
	const addr = "stepsecurity_github_run_policy.test"
	const dataAddr = "data.stepsecurity_github_run_policies.test"
	const nested = "policy_config.check_nested_actions"
	const dataNested = "run_policies.0.policy_config.check_nested_actions"

	allSet := `
    allow_maintained_actions = true
    allow_internal_actions   = true
    check_nested_actions     = true`
	nestedOff := `    check_nested_actions = false`

	settled := func(config string) resource.TestStep {
		return resource.TestStep{
			Config: config,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}

	testAccGithubRunPolicyAgainstFake(t, backend,
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(false, ""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "policy_config.allow_maintained_actions", "false"),
				resource.TestCheckResourceAttr(addr, "policy_config.allow_internal_actions", "false"),
				resource.TestCheckNoResourceAttr(addr, nested),
				resource.TestCheckNoResourceAttr(dataAddr, dataNested),
				checkBackend(expectActionSources(backend, map[string]bool{})),
			),
		},
		settled(githubRunPolicyActionSourcesFixture(false, "")),
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(false, allSet),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "policy_config.allow_maintained_actions", "true"),
				resource.TestCheckResourceAttr(addr, "policy_config.allow_internal_actions", "true"),
				resource.TestCheckResourceAttr(addr, nested, "true"),
				resource.TestCheckResourceAttr(dataAddr, "run_policies.0.policy_config.allow_maintained_actions", "true"),
				resource.TestCheckResourceAttr(dataAddr, "run_policies.0.policy_config.allow_internal_actions", "true"),
				resource.TestCheckResourceAttr(dataAddr, dataNested, "true"),
				checkBackend(expectActionSources(backend, map[string]bool{
					"allow_maintained_actions": true, "allow_internal_actions": true, "check_nested_actions": true,
				})),
			),
		},
		settled(githubRunPolicyActionSourcesFixture(false, allSet)),
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(true, allSet),
			Check: checkBackend(expectActionSources(backend, map[string]bool{
				"allow_maintained_actions": true, "allow_internal_actions": true, "check_nested_actions": true,
			})),
		},
		resource.TestStep{
			ResourceName:                         addr,
			ImportState:                          true,
			ImportStateIdFunc:                    importRunPolicyID(backend),
			ImportStateVerify:                    true,
			ImportStateVerifyIdentifierAttribute: "policy_id",
		},
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(true, nestedOff),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, nested, "false"),
				resource.TestCheckResourceAttr(dataAddr, dataNested, "false"),
				checkBackend(expectActionSources(backend, map[string]bool{"check_nested_actions": false})),
			),
		},
		settled(githubRunPolicyActionSourcesFixture(true, nestedOff)),
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(true, ""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(addr, nested),
				checkBackend(expectActionSources(backend, map[string]bool{})),
			),
		},
		settled(githubRunPolicyActionSourcesFixture(true, "")),
	)
}
