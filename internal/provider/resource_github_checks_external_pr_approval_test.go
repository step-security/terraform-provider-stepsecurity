package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
)

const externalPRApprovalCheck = "external_pr_approval"

func externalPRApprovalFixture(enable bool, settings string) string {
	if settings != "" {
		settings = "\n    settings = " + settings
	}
	return githubChecksFixture(fmt.Sprintf(`
  controls = [
    { control = "Script Injection", enable = true, type = "required" },
    {
      control = "External PR Approval"
      enable  = %t
      type    = "required"%s
    },
  ]
  required_checks = { repos = ["*"] }
`, enable, settings))
}

// externalPRApprovalStored returns the full settings as the API stores them (decoded from
// JSON), with the given ones changed from their default.
func externalPRApprovalStored(changed map[string]any) map[string]any {
	stored := map[string]any{
		"approvals_required":                  float64(2),
		"exempt_repos":                        []any{},
		"author_allowlist":                    []any{},
		"reviewer_denylist":                   []any{},
		"ignore_bot_approvals":                true,
		"trusted_bot_reviewers":               []any{},
		"require_write_collaborator_approval": false,
	}
	maps.Copy(stored, changed)
	return stored
}

func expectStoredExternalPRApproval(backend *fakeGithubChecksBackend, enabled bool, changed map[string]any) func(*terraform.State) error {
	return func(*terraform.State) error {
		got := backend.check(externalPRApprovalCheck)
		want := stepsecurityapi.CheckConfig{Enabled: enabled, Type: "required", Settings: externalPRApprovalStored(changed)}
		if !reflect.DeepEqual(got, want) {
			return fmt.Errorf("stored check = %#v, want %#v", got, want)
		}
		return nil
	}
}

func storeExternalPRApproval(backend *fakeGithubChecksBackend, enabled bool, settings map[string]any) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.stored.Checks[externalPRApprovalCheck] = stepsecurityapi.CheckConfig{Enabled: enabled, Type: "required", Settings: settings}
}

func emptyPlan() tfresource.ConfigPlanChecks {
	return tfresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
}

// TestAccGithubChecksExternalPRApprovalSettings walks the control through create, a change to
// each setting, removed settings and off, checking what reaches the backend and that every
// step plans clean afterwards.
func TestAccGithubChecksExternalPRApprovalSettings(t *testing.T) {
	backend := newFakeGithubChecksBackend()

	const full = `{
      approvals_required                  = 3
      exempt_repos                        = ["repo-b", "example-org/repo-a"]
      author_allowlist                    = ["example-user", "dependabot[bot]"]
      reviewer_denylist                   = ["other-user"]
      ignore_bot_approvals                = false
      trusted_bot_reviewers               = ["review-app[bot]"]
      require_write_collaborator_approval = true
    }`
	fullStored := map[string]any{
		"approvals_required":                  float64(3),
		"exempt_repos":                        []any{"repo-b", "example-org/repo-a"},
		"author_allowlist":                    []any{"example-user", "dependabot[bot]"},
		"reviewer_denylist":                   []any{"other-user"},
		"ignore_bot_approvals":                false,
		"trusted_bot_reviewers":               []any{"review-app[bot]"},
		"require_write_collaborator_approval": true,
	}

	steps := []tfresource.TestStep{}
	for _, s := range []struct {
		enable   bool
		settings string
		want     map[string]any
	}{
		{true, ``, nil},
		{true, full, fullStored},
		// One setting at a time. The ones left out go back to their default.
		{true, `{ approvals_required = 10 }`, map[string]any{"approvals_required": float64(10)}},
		{true, `{ exempt_repos = ["repo-a"] }`, map[string]any{"exempt_repos": []any{"repo-a"}}},
		{true, `{ author_allowlist = ["example-user"] }`, map[string]any{"author_allowlist": []any{"example-user"}}},
		{true, `{ reviewer_denylist = ["example-user"] }`, map[string]any{"reviewer_denylist": []any{"example-user"}}},
		{true, `{ ignore_bot_approvals = false }`, map[string]any{"ignore_bot_approvals": false}},
		{true, `{ ignore_bot_approvals = false, trusted_bot_reviewers = ["review-app[bot]"] }`, map[string]any{"ignore_bot_approvals": false, "trusted_bot_reviewers": []any{"review-app[bot]"}}},
		{true, `{ require_write_collaborator_approval = true }`, map[string]any{"require_write_collaborator_approval": true}},
		// Every way to write the defaults.
		{true, `{}`, nil},
		{true, `{ exempt_repos = [], author_allowlist = [], reviewer_denylist = [], trusted_bot_reviewers = [] }`, nil},
		{true, `{ approvals_required = 2, ignore_bot_approvals = true, require_write_collaborator_approval = false }`, nil},
		// Off, with the settings kept and then cleared.
		{true, full, fullStored},
		{false, full, fullStored},
		{false, ``, nil},
		{true, ``, nil},
	} {
		config := externalPRApprovalFixture(s.enable, s.settings)
		steps = append(steps,
			tfresource.TestStep{Config: config, Check: expectStoredExternalPRApproval(backend, s.enable, s.want)},
			tfresource.TestStep{Config: config, ConfigPlanChecks: emptyPlan()},
		)
	}
	testAccGithubChecks(t, backend, false, steps...)
}

// TestAccGithubChecksExternalPRApprovalPlanShowsDefaults: settings left out are planned with
// their default instead of "(known after apply)", and cool_down_period, which has a schema
// default, is planned as null.
func TestAccGithubChecksExternalPRApprovalPlanShowsDefaults(t *testing.T) {
	// A new path each time: paths built from a shared one overwrite each other.
	setting := func(name string) tfjsonpath.Path {
		return tfjsonpath.New("controls").AtSliceIndex(1).AtMapKey("settings").AtMapKey(name)
	}
	for name, block := range map[string]string{"no_block": ``, "empty_block": `{}`} {
		t.Run(name, func(t *testing.T) {
			testAccGithubChecks(t, newFakeGithubChecksBackend(), false, tfresource.TestStep{
				Config: externalPRApprovalFixture(true, block),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectKnownValue(githubChecksAddress, setting("approvals_required"), knownvalue.Int64Exact(2)),
					plancheck.ExpectKnownValue(githubChecksAddress, setting("ignore_bot_approvals"), knownvalue.Bool(true)),
					plancheck.ExpectKnownValue(githubChecksAddress, setting("require_write_collaborator_approval"), knownvalue.Bool(false)),
					plancheck.ExpectKnownValue(githubChecksAddress, setting("exempt_repos"), knownvalue.Null()),
					plancheck.ExpectKnownValue(githubChecksAddress, setting("cool_down_period"), knownvalue.Null()),
				}},
			})
		})
	}
}

// TestAccGithubChecksExternalPRApprovalRemoved: removing the control from the file turns it
// off. The API keeps returning it, disabled and with its old settings, which is not a change.
func TestAccGithubChecksExternalPRApprovalRemoved(t *testing.T) {
	backend := newFakeGithubChecksBackend()
	without := githubChecksFixture(`
  controls        = [{ control = "Script Injection", enable = true, type = "required" }]
  required_checks = { repos = ["*"] }
`)
	testAccGithubChecks(t, backend, false,
		tfresource.TestStep{Config: externalPRApprovalFixture(true, `{ approvals_required = 4 }`)},
		tfresource.TestStep{
			Config: without,
			Check:  expectStoredExternalPRApproval(backend, false, map[string]any{"approvals_required": float64(4)}),
		},
		tfresource.TestStep{Config: without, ConfigPlanChecks: emptyPlan()},
	)
}

// TestAccGithubChecksExternalPRApprovalMovesInList swaps the control with one that takes other
// settings. Terraform carries prior values over by position, so none may leak.
func TestAccGithubChecksExternalPRApprovalMovesInList(t *testing.T) {
	const (
		approval = `{ control = "External PR Approval", enable = true, type = "required", settings = { approvals_required = 5, ignore_bot_approvals = false } },`
		bare     = `{ control = "External PR Approval", enable = true, type = "required", settings = {} },`
		pwn      = `{ control = "PWN Request", enable = true, type = "required", settings = { ignore_for_non_public_repos = true } },`
		cooldown = `{ control = "NPM Package Cooldown", enable = true, type = "required", settings = { cool_down_period = 5 } },`
	)
	backend := newFakeGithubChecksBackend()
	steps := []tfresource.TestStep{}
	for _, s := range []struct {
		controls string
		want     map[string]any
	}{
		{approval + pwn + cooldown, map[string]any{"approvals_required": float64(5), "ignore_bot_approvals": false}},
		{pwn + cooldown + bare, nil},
		{cooldown + bare + pwn, nil},
	} {
		config := githubChecksFixture("  controls = [" + s.controls + "]\n")
		steps = append(steps,
			tfresource.TestStep{Config: config, Check: expectStoredExternalPRApproval(backend, true, s.want)},
			tfresource.TestStep{Config: config, ConfigPlanChecks: emptyPlan()},
		)
	}
	testAccGithubChecks(t, backend, false, steps...)
}

// TestAccGithubChecksExternalPRApprovalImport imports a setup made outside Terraform.
func TestAccGithubChecksExternalPRApprovalImport(t *testing.T) {
	testCases := map[string]struct {
		stored   map[string]any
		settings string
		// oneChange: the first plan after the import shows a change that one apply clears.
		oneChange bool
	}{
		"configured": {
			stored:   externalPRApprovalStored(map[string]any{"approvals_required": 3, "exempt_repos": []string{"repo-a"}}),
			settings: `{ approvals_required = 3, exempt_repos = ["repo-a"] }`,
		},
		"settings_missing_from_response": {stored: map[string]any{"approvals_required": 3}, settings: `{ approvals_required = 3 }`},
		"no_stored_settings":             {settings: ``},
		"empty_list_in_config": {
			stored:    externalPRApprovalStored(nil),
			settings:  `{ exempt_repos = [] }`,
			oneChange: true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			backend := newFakeGithubChecksBackend()
			storeExternalPRApproval(backend, true, tc.stored)
			backend.stored.Checks["script_injection_check"] = stepsecurityapi.CheckConfig{Enabled: true, Type: "required"}
			backend.stored.EnableRequiredChecksForAllNewRepos = ptr(true)

			// Import lists controls by name.
			settings := ""
			if tc.settings != "" {
				settings = ", settings = " + tc.settings
			}
			config := githubChecksFixture(`
  controls = [
    { control = "External PR Approval", enable = true, type = "required"` + settings + ` },
    { control = "Script Injection", enable = true, type = "required" },
  ]
  required_checks = { repos = ["*"] }
`)
			steps := []tfresource.TestStep{{
				Config:             config,
				ResourceName:       githubChecksAddress,
				ImportState:        true,
				ImportStateId:      "step-terraform-tests",
				ImportStatePersist: true,
			}}
			if tc.oneChange {
				steps = append(steps,
					tfresource.TestStep{Config: config, PlanOnly: true, ExpectNonEmptyPlan: true},
					tfresource.TestStep{Config: config},
				)
			}
			steps = append(steps, tfresource.TestStep{Config: config, ConfigPlanChecks: emptyPlan()})
			testAccGithubChecks(t, backend, false, steps...)
		})
	}
}

// TestAccGithubChecksExternalPRApprovalOutOfBandChangeIsDrift: a setting changed outside
// Terraform shows in the plan, and one apply puts it back.
func TestAccGithubChecksExternalPRApprovalOutOfBandChangeIsDrift(t *testing.T) {
	backend := newFakeGithubChecksBackend()
	config := externalPRApprovalFixture(true, "")
	testAccGithubChecks(t, backend, false,
		tfresource.TestStep{Config: config},
		tfresource.TestStep{
			PreConfig: func() {
				storeExternalPRApproval(backend, true, externalPRApprovalStored(map[string]any{"approvals_required": 1}))
			},
			Config:             config,
			PlanOnly:           true,
			ExpectNonEmptyPlan: true,
		},
		tfresource.TestStep{Config: config, Check: expectStoredExternalPRApproval(backend, true, nil)},
		tfresource.TestStep{Config: config, ConfigPlanChecks: emptyPlan()},
	)
}

// TestAccGithubChecksExternalPRApprovalMissingPermission: turning the control on without the
// Members permission fails the apply with the API's message, on create and on update, and
// works once the permission is accepted.
func TestAccGithubChecksExternalPRApprovalMissingPermission(t *testing.T) {
	const link = "https://github.com/organizations/example-org/settings/installations/1"
	message := regexp.MustCompile(`(?s)status:\s+400.*Members\s+\(read\).*` + regexp.QuoteMeta(link))
	backend := newFakeGithubChecksBackend()
	backend.membersPermissionError = "it needs the Members (read) permission: " + link

	on, off := externalPRApprovalFixture(true, ""), externalPRApprovalFixture(false, "")
	testAccGithubChecks(t, backend, false,
		tfresource.TestStep{Config: on, ExpectError: message},
		tfresource.TestStep{Config: off},
		tfresource.TestStep{Config: on, ExpectError: message},
		// The failed update left the state as it was.
		tfresource.TestStep{Config: off, ConfigPlanChecks: emptyPlan()},
		tfresource.TestStep{
			PreConfig: func() {
				backend.mu.Lock()
				backend.membersPermissionError = ""
				backend.mu.Unlock()
			},
			Config: on,
			Check:  expectStoredExternalPRApproval(backend, true, nil),
		},
	)
}

// TestAccGithubChecksExternalPRApprovalValueUnknownAtPlan takes settings from another resource,
// so they are unknown when the config is first validated and planned.
func TestAccGithubChecksExternalPRApprovalValueUnknownAtPlan(t *testing.T) {
	backend := newFakeGithubChecksBackend()
	config := func(approvals int) string {
		return fmt.Sprintf(`
resource "terraform_data" "input" {
  input = { approvals = %d, bot = "review-app[bot]", ignore_bots = false }
}
`, approvals) + externalPRApprovalFixture(true, `{
      approvals_required    = terraform_data.input.output.approvals
      ignore_bot_approvals  = terraform_data.input.output.ignore_bots
      trusted_bot_reviewers = [terraform_data.input.output.bot]
    }`)
	}
	testAccGithubChecks(t, backend, false,
		tfresource.TestStep{
			Config: config(3),
			Check: expectStoredExternalPRApproval(backend, true, map[string]any{
				"approvals_required": float64(3), "ignore_bot_approvals": false, "trusted_bot_reviewers": []any{"review-app[bot]"},
			}),
		},
		tfresource.TestStep{Config: config(3), ConfigPlanChecks: emptyPlan()},
		tfresource.TestStep{Config: config(11), ExpectError: regexp.MustCompile(`Invalid approvals_required`)},
	)
}

// TestAccGithubChecksUpgradeWithSettings: configs that don't use the control plan empty after
// upgrading from the previous release, including the ones with a settings block, and an
// unrelated change after the upgrade shows none of the new settings.
func TestAccGithubChecksUpgradeWithSettings(t *testing.T) {
	const body = `
  controls = [
    { control = "NPM Package Cooldown", enable = true, type = "required", settings = { cool_down_period = 5, packages_to_exempt_in_cooldown_check = ["lodash"] } },
    { control = "PyPI Package Cooldown", enable = true, type = "required", settings = {} },
    { control = "Maven Package Cooldown", enable = false, type = "optional" },
    { control = "Script Injection", enable = true, type = "required" },
  ]
  required_checks = { repos = ["*"] }
`
	unrelated := []plancheck.PlanCheck{}
	for i := range 2 {
		for _, name := range []string{"approvals_required", "ignore_bot_approvals", "require_write_collaborator_approval", "exempt_repos"} {
			unrelated = append(unrelated, plancheck.ExpectKnownValue(githubChecksAddress,
				tfjsonpath.New("controls").AtSliceIndex(i).AtMapKey("settings").AtMapKey(name), knownvalue.Null()))
		}
	}
	testAccGithubChecks(t, newFakeGithubChecksBackend(), true,
		tfresource.TestStep{ExternalProviders: githubChecksPreviousRelease, Config: githubChecksFixture(body)},
		tfresource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   githubChecksFixture(body),
			ConfigPlanChecks:         emptyPlan(),
		},
		tfresource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   githubChecksFixture(body + `  custom_description = "changed"` + "\n"),
			ConfigPlanChecks:         tfresource.ConfigPlanChecks{PreApply: unrelated},
		},
	)
}

// externalPRApprovalSettings builds a settings object from the attributes a config sets.
func externalPRApprovalSettings(set map[string]attr.Value) types.Object {
	attrs := nullControlSettings()
	maps.Copy(attrs, set)
	return types.ObjectValueMust(controlSettingsAttrTypes(), attrs)
}

func stringList(values ...string) types.List {
	items := []attr.Value{}
	for _, v := range values {
		items = append(items, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, items)
}

func TestGithubChecksResource_ValidateConfig_ExternalPRApproval(t *testing.T) {
	t.Parallel()

	unknownItem := types.ListValueMust(types.StringType, []attr.Value{types.StringUnknown()})
	nullItem := types.ListValueMust(types.StringType, []attr.Value{types.StringNull()})
	const noEffect = "trusted_bot_reviewers has no effect"

	testCases := []struct {
		name     string
		control  string // External PR Approval when empty
		settings map[string]attr.Value
		wantErr  string
		wantWarn string
	}{
		{name: "empty_block"},
		{name: "approvals_min", settings: map[string]attr.Value{approvalsRequiredAttr: types.Int64Value(1)}},
		{name: "approvals_max", settings: map[string]attr.Value{approvalsRequiredAttr: types.Int64Value(10)}},
		{name: "approvals_zero", settings: map[string]attr.Value{approvalsRequiredAttr: types.Int64Value(0)}, wantErr: "should be between 1 and 10"},
		{name: "approvals_too_many", settings: map[string]attr.Value{approvalsRequiredAttr: types.Int64Value(11)}, wantErr: "should be between 1 and 10"},
		{name: "approvals_unknown", settings: map[string]attr.Value{approvalsRequiredAttr: types.Int64Unknown()}},

		{name: "repos", settings: map[string]attr.Value{exemptReposAttr: stringList("repo", "example-org/repo.js", ".github", "a_b")}},
		{name: "repo_pattern", settings: map[string]attr.Value{exemptReposAttr: stringList("example-org/*")}, wantErr: "Invalid exempt_repos"},
		{name: "repo_url", settings: map[string]attr.Value{exemptReposAttr: stringList("github.com/example-org/repo")}, wantErr: "Invalid exempt_repos"},
		{name: "repo_empty", settings: map[string]attr.Value{exemptReposAttr: stringList("")}, wantErr: "Invalid exempt_repos"},
		{name: "repo_space", settings: map[string]attr.Value{exemptReposAttr: stringList("repo ")}, wantErr: "Invalid exempt_repos"},
		{name: "repo_null", settings: map[string]attr.Value{exemptReposAttr: nullItem}, wantErr: "Invalid exempt_repos"},
		{name: "repo_unknown", settings: map[string]attr.Value{exemptReposAttr: unknownItem}},

		{name: "logins", settings: map[string]attr.Value{authorAllowlistAttr: stringList("example-user", "user_corp", "dependabot[bot]"), reviewerDenylistAttr: stringList("example-user")}},
		{name: "author_at_sign", settings: map[string]attr.Value{authorAllowlistAttr: stringList("@example-user")}, wantErr: "Invalid author_allowlist"},
		{name: "reviewer_pattern", settings: map[string]attr.Value{reviewerDenylistAttr: stringList("example-*")}, wantErr: "Invalid reviewer_denylist"},

		{name: "trusted_bot", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolValue(false), trustedBotReviewersAttr: stringList("review-app[bot]")}},
		{name: "trusted_not_a_bot", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolValue(false), trustedBotReviewersAttr: stringList("example-user")}, wantErr: "expected a bot login"},
		{name: "trusted_only_suffix", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolValue(false), trustedBotReviewersAttr: stringList("[bot]")}, wantErr: "expected a bot login"},
		{name: "trusted_github_actions", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolValue(false), trustedBotReviewersAttr: stringList("GitHub-Actions[bot]")}, wantErr: "can't be trusted"},
		{name: "trusted_unknown_item", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolValue(false), trustedBotReviewersAttr: unknownItem}},
		{name: "trusted_unknown_list", settings: map[string]attr.Value{trustedBotReviewersAttr: types.ListUnknown(types.StringType)}},
		{name: "trusted_ignored_by_default", settings: map[string]attr.Value{trustedBotReviewersAttr: stringList("review-app[bot]")}, wantWarn: noEffect},
		{name: "trusted_ignored", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolValue(true), trustedBotReviewersAttr: stringList("review-app[bot]")}, wantWarn: noEffect},
		{name: "trusted_ignore_unknown", settings: map[string]attr.Value{ignoreBotApprovalsAttr: types.BoolUnknown(), trustedBotReviewersAttr: stringList("review-app[bot]")}},
		{name: "trusted_empty", settings: map[string]attr.Value{trustedBotReviewersAttr: stringList()}},

		{name: "cooldown_setting", settings: map[string]attr.Value{"cool_down_period": types.Int64Value(3)}, wantErr: "can't provide cool_down_period"},
		{name: "packages_setting", settings: map[string]attr.Value{"packages_to_exempt_in_cooldown_check": stringList("a")}, wantErr: "can't provide packages_to_exempt"},
		{name: "actions_setting", settings: map[string]attr.Value{"actions_to_exempt_in_cooldown_check": stringList("a/b")}, wantErr: "can't provide actions_to_exempt"},
		{name: "non_public_setting", settings: map[string]attr.Value{"ignore_for_non_public_repos": types.BoolValue(true)}, wantErr: "can't provide ignore_for_non_public_repos"},
	}
	// Each setting on each kind of control it doesn't belong to.
	for name, value := range map[string]attr.Value{
		approvalsRequiredAttr:                types.Int64Value(2),
		exemptReposAttr:                      stringList(),
		authorAllowlistAttr:                  stringList("example-user"),
		reviewerDenylistAttr:                 stringList("example-user"),
		ignoreBotApprovalsAttr:               types.BoolValue(true),
		trustedBotReviewersAttr:              stringList("review-app[bot]"),
		requireWriteCollaboratorApprovalAttr: types.BoolValue(false),
	} {
		for control, want := range map[string]string{
			"NPM Package Cooldown":            "can't provide " + name,
			actionCooldownControl:             "can't provide " + name,
			pwnRequestControl:                 "can't provide " + name,
			scriptInjectionControl:            "can't provide " + name,
			"NPM Package Compromised Updates": "can't provide settings",
		} {
			testCases = append(testCases, struct {
				name     string
				control  string
				settings map[string]attr.Value
				wantErr  string
				wantWarn string
			}{name: name + "_on_" + control, control: control, settings: map[string]attr.Value{name: value}, wantErr: want})
		}
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.control == "" {
				tc.control = externalPRApprovalControl
			}
			ctx := context.Background()
			r := &githubChecksResource{}
			resp := &resource.ValidateConfigResponse{}
			r.ValidateConfig(ctx, mustValidateConfigRequest(t, ctx, r, githubChecksModel{
				Owner: types.StringValue(testOwner),
				Controls: mustControlsList([]control{{
					Control:  types.StringValue(tc.control),
					Enable:   types.BoolValue(true),
					Type:     types.StringValue("required"),
					Settings: externalPRApprovalSettings(tc.settings),
				}}),
			}), resp)

			checkDiags := func(kind string, got diag.Diagnostics, want string) {
				if want == "" && len(got) > 0 {
					t.Errorf("unexpected %s: %v", kind, got)
				}
				if want != "" && !strings.Contains(fmt.Sprint(got), want) {
					t.Errorf("%s = %v, want one containing %q", kind, got, want)
				}
			}
			checkDiags("errors", resp.Diagnostics.Errors(), tc.wantErr)
			checkDiags("warnings", resp.Diagnostics.Warnings(), tc.wantWarn)
		})
	}
}

// TestGithubChecksResource_ExternalPRApprovalFromAPI reads stored settings the way the check
// does: missing or malformed ones are the default.
func TestGithubChecksResource_ExternalPRApprovalFromAPI(t *testing.T) {
	t.Parallel()

	defaults := externalPRApprovalDefaults()
	with := func(changed map[string]attr.Value) types.Object {
		attrs := maps.Clone(defaults)
		maps.Copy(attrs, changed)
		return externalPRApprovalSettings(attrs)
	}
	testCases := map[string]struct {
		settings string
		want     types.Object
	}{
		"null":        {`null`, with(nil)},
		"empty":       {`{}`, with(nil)},
		"empty_lists": {`{"exempt_repos": [], "author_allowlist": null}`, with(nil)},
		"malformed":   {`{"approvals_required": "three", "ignore_bot_approvals": "no", "exempt_repos": "a"}`, with(nil)},
		"set": {
			`{"approvals_required": 4, "ignore_bot_approvals": false, "trusted_bot_reviewers": ["b[bot]", "a[bot]"]}`,
			with(map[string]attr.Value{
				approvalsRequiredAttr:   types.Int64Value(4),
				ignoreBotApprovalsAttr:  types.BoolValue(false),
				trustedBotReviewersAttr: stringList("b[bot]", "a[bot]"),
			}),
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var settings map[string]any
			if err := json.Unmarshal([]byte(tc.settings), &settings); err != nil {
				t.Fatal(err)
			}
			if got := externalPRApprovalSettingsFromAPI(settings); !got.Equal(tc.want) {
				t.Errorf("settings = %v, want %v", got, tc.want)
			}
		})
	}
}
