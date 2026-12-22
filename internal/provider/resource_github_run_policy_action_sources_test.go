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
			for _, key := range []string{"use_action_governance", "allow_internal_actions"} {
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

// TestAccGithubRunPolicyActionSourcesLifecycle sets the options, carries them through an
// unrelated update (the PUT replaces the whole policy), imports them and removes them,
// with the plan settled after each change.
func TestAccGithubRunPolicyActionSourcesLifecycle(t *testing.T) {
	backend := newFakeRunPolicyBackend()
	const addr = "stepsecurity_github_run_policy.test"
	const dataAddr = "data.stepsecurity_github_run_policies.test"

	allSet := `
    use_action_governance  = true
    allow_internal_actions = true`
	stored := map[string]bool{"use_action_governance": true, "allow_internal_actions": true}

	settled := func(config string) resource.TestStep {
		return resource.TestStep{
			Config: config,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}
	unset := resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr(addr, "policy_config.use_action_governance", "false"),
		resource.TestCheckResourceAttr(addr, "policy_config.allow_internal_actions", "false"),
		checkBackend(expectActionSources(backend, map[string]bool{})),
	)

	testAccGithubRunPolicyAgainstFake(t, backend,
		resource.TestStep{Config: githubRunPolicyActionSourcesFixture(false, ""), Check: unset},
		settled(githubRunPolicyActionSourcesFixture(false, "")),
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(false, allSet),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "policy_config.use_action_governance", "true"),
				resource.TestCheckResourceAttr(addr, "policy_config.allow_internal_actions", "true"),
				resource.TestCheckResourceAttr(dataAddr, "run_policies.0.policy_config.use_action_governance", "true"),
				resource.TestCheckResourceAttr(dataAddr, "run_policies.0.policy_config.allow_internal_actions", "true"),
				checkBackend(expectActionSources(backend, stored)),
			),
		},
		settled(githubRunPolicyActionSourcesFixture(false, allSet)),
		resource.TestStep{
			Config: githubRunPolicyActionSourcesFixture(true, allSet),
			Check:  checkBackend(expectActionSources(backend, stored)),
		},
		resource.TestStep{
			ResourceName:                         addr,
			ImportState:                          true,
			ImportStateIdFunc:                    importRunPolicyID(backend),
			ImportStateVerify:                    true,
			ImportStateVerifyIdentifierAttribute: "policy_id",
		},
		resource.TestStep{Config: githubRunPolicyActionSourcesFixture(true, ""), Check: unset},
		settled(githubRunPolicyActionSourcesFixture(true, "")),
	)
}
