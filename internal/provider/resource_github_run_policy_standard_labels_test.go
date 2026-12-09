package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

// setHardenRunnerStandard mimics an edit made outside Terraform, e.g. in the console.
func (b *fakeRunPolicyBackend) setHardenRunnerStandard(value *bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, policy := range b.stored {
		policy.PolicyConfig.HardenRunnerStandardRunnerLabels = value
		b.stored[id] = policy
	}
}

func expectHardenRunnerStandard(backend *fakeRunPolicyBackend, want *bool) func() error {
	return func() error {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		for _, policy := range backend.stored {
			got := policy.PolicyConfig.HardenRunnerStandardRunnerLabels
			switch {
			case got == nil && want == nil:
				return nil
			case got == nil || want == nil || *got != *want:
				return fmt.Errorf("backend harden_runner_standard_runner_labels = %s, want %s", describeBoolPointer(got), describeBoolPointer(want))
			}
			return nil
		}
		return fmt.Errorf("no policy stored")
	}
}

func describeBoolPointer(v *bool) string {
	if v == nil {
		return "unset"
	}
	return fmt.Sprintf("%t", *v)
}

func boolPointer(v bool) *bool { return &v }

// TestAccGithubRunPolicyHardenRunnerStandardLabelsLifecycle covers leaving the
// attribute unset (the backend falls back to enable_standard_runner_labels), setting it
// apart from enable_standard_runner_labels, keeping it when the attribute is later
// omitted, and a settled plan.
func TestAccGithubRunPolicyHardenRunnerStandardLabelsLifecycle(t *testing.T) {
	backend := newFakeRunPolicyBackend()
	const addr = "stepsecurity_github_run_policy.test"
	const attr = "policy_config.harden_runner_standard_runner_labels"

	testAccGithubRunPolicyAgainstFake(t, backend,
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(false, `    enable_standard_runner_labels = true`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(addr, attr),
				checkBackend(expectHardenRunnerStandard(backend, nil)),
			),
		},
		// Runs-on keeps the standard set while Harden Runner stops targeting it.
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(false, `    enable_standard_runner_labels = true
    harden_runner_standard_runner_labels = false`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, attr, "false"),
				resource.TestCheckResourceAttr(addr, "policy_config.enable_standard_runner_labels", "true"),
				checkBackend(expectHardenRunnerStandard(backend, boolPointer(false))),
			),
		},
		// Omitting the attribute keeps the backend value, even when another field
		// changes and the full-replace PUT goes out.
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(true, `    enable_standard_runner_labels = true`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, attr, "false"),
				checkBackend(expectHardenRunnerStandard(backend, boolPointer(false))),
			),
		},
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(true, `    harden_runner_standard_runner_labels = true`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, attr, "true"),
				resource.TestCheckResourceAttr(addr, "policy_config.enable_standard_runner_labels", "false"),
				checkBackend(expectHardenRunnerStandard(backend, boolPointer(true))),
			),
		},
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(true, `    harden_runner_standard_runner_labels = true`),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		},
	)
}

// TestAccGithubRunPolicyHardenRunnerStandardLabelsSetOutsideTerraform is the
// configuration of a user who never set the attribute, which is also what state
// written by an earlier provider version looks like. A value set in the console must
// show up in state without a diff and survive an unrelated apply.
func TestAccGithubRunPolicyHardenRunnerStandardLabelsSetOutsideTerraform(t *testing.T) {
	backend := newFakeRunPolicyBackend()
	const addr = "stepsecurity_github_run_policy.test"
	const attr = "policy_config.harden_runner_standard_runner_labels"

	testAccGithubRunPolicyAgainstFake(t, backend,
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(false, ""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(addr, attr),
				checkBackend(expectHardenRunnerStandard(backend, nil)),
			),
		},
		resource.TestStep{
			PreConfig: func() { backend.setHardenRunnerStandard(boolPointer(true)) },
			Config:    githubRunPolicyExcludedLabelsFixture(false, ""),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
			Check: resource.TestCheckResourceAttr(addr, attr, "true"),
		},
		resource.TestStep{
			Config: githubRunPolicyExcludedLabelsFixture(true, ""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(addr, "policy_config.is_dry_run", "true"),
				resource.TestCheckResourceAttr(addr, attr, "true"),
				checkBackend(expectHardenRunnerStandard(backend, boolPointer(true))),
			),
		},
	)
}
