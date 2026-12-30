package provider

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// externalPRApprovalControl fails a PR in a public repository that contains code from outside
// the organization until its latest commit has enough approvals.
const externalPRApprovalControl = "External PR Approval"

// The settings of the External PR Approval control. The API stores each one under the same
// name as the Terraform attribute.
const (
	approvalsRequiredAttr                = "approvals_required"
	exemptReposAttr                      = "exempt_repos"
	authorAllowlistAttr                  = "author_allowlist"
	reviewerDenylistAttr                 = "reviewer_denylist"
	ignoreBotApprovalsAttr               = "ignore_bot_approvals"
	trustedBotReviewersAttr              = "trusted_bot_reviewers"
	requireWriteCollaboratorApprovalAttr = "require_write_collaborator_approval"
)

// githubActionsBot can't be a trusted reviewer: a workflow could approve its own PR.
const githubActionsBot = "github-actions[bot]"

const (
	minApprovalsRequired = 1
	maxApprovalsRequired = 10
)

// externalPRApprovalListAttrs are the list settings. An empty list and no list mean the same.
var externalPRApprovalListAttrs = []string{
	exemptReposAttr,
	authorAllowlistAttr,
	reviewerDenylistAttr,
	trustedBotReviewersAttr,
}

// externalPRApprovalDefaults returns the values the API uses for the settings that have a
// default other than an empty list.
func externalPRApprovalDefaults() map[string]attr.Value {
	return map[string]attr.Value{
		approvalsRequiredAttr:                types.Int64Value(2),
		ignoreBotApprovalsAttr:               types.BoolValue(true),
		requireWriteCollaboratorApprovalAttr: types.BoolValue(false),
	}
}

var (
	exemptRepoPattern  = regexp.MustCompile(`^([A-Za-z0-9_-]+/)?[A-Za-z0-9._-]+$`)
	githubLoginPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(\[[Bb][Oo][Tt]\])?$`)
)

// validateExternalPRApprovalSettings checks a settings block of the External PR Approval
// control. The API replaces invalid values with defaults or limits without an error, so they
// have to be caught here. Values that aren't known yet are skipped; they are validated again
// once they are.
func validateExternalPRApprovalSettings(settings types.Object, diags *diag.Diagnostics) {
	attrs := settings.Attributes()

	for _, name := range []string{"cool_down_period", "packages_to_exempt_in_cooldown_check", "actions_to_exempt_in_cooldown_check", "ignore_for_non_public_repos"} {
		if isSet(attrs[name]) {
			diags.AddError(
				"can't provide "+name,
				name+" is not applicable to the "+externalPRApprovalControl+" control",
			)
		}
	}

	if approvals, ok := attrs[approvalsRequiredAttr].(types.Int64); ok && isSet(approvals) {
		if v := approvals.ValueInt64(); v < minApprovalsRequired || v > maxApprovalsRequired {
			diags.AddError(
				"Invalid "+approvalsRequiredAttr,
				fmt.Sprintf("%s should be between %d and %d, got %d", approvalsRequiredAttr, minApprovalsRequired, maxApprovalsRequired, v),
			)
		}
	}

	validateStringItems(attrs, exemptReposAttr, diags, func(v string) string {
		if !exemptRepoPattern.MatchString(v) {
			return "expected an exact repository name, as repo or org/repo, without patterns"
		}
		return ""
	})
	for _, name := range []string{authorAllowlistAttr, reviewerDenylistAttr} {
		validateStringItems(attrs, name, diags, func(v string) string {
			if !githubLoginPattern.MatchString(v) {
				return "expected a GitHub login, without @ or patterns"
			}
			return ""
		})
	}
	validateStringItems(attrs, trustedBotReviewersAttr, diags, func(v string) string {
		switch {
		case strings.EqualFold(v, githubActionsBot):
			return githubActionsBot + " can't be trusted, because a workflow could approve its own pull request"
		case !strings.HasSuffix(strings.ToLower(v), "[bot]") || !githubLoginPattern.MatchString(v):
			return "expected a bot login ending in [bot]"
		}
		return ""
	})

	trusted, ok := attrs[trustedBotReviewersAttr].(types.List)
	ignoreBots, okIgnore := attrs[ignoreBotApprovalsAttr].(types.Bool)
	if ok && okIgnore && len(trusted.Elements()) > 0 && !ignoreBots.IsUnknown() && (ignoreBots.IsNull() || ignoreBots.ValueBool()) {
		diags.AddWarning(
			trustedBotReviewersAttr+" has no effect",
			trustedBotReviewersAttr+" is only used when "+ignoreBotApprovalsAttr+" is false. "+ignoreBotApprovalsAttr+" is true by default.",
		)
	}
}

// validateStringItems reports every item of a list setting that problem returns a message for.
func validateStringItems(attrs map[string]attr.Value, name string, diags *diag.Diagnostics, problem func(string) string) {
	list, ok := attrs[name].(types.List)
	if !ok || !isSet(list) {
		return
	}
	for _, item := range list.Elements() {
		v, ok := item.(types.String)
		if !ok || v.IsUnknown() {
			continue
		}
		if msg := problem(v.ValueString()); msg != "" {
			diags.AddError("Invalid "+name, fmt.Sprintf("invalid value %q in %s: %s", v.ValueString(), name, msg))
		}
	}
}

// rejectExternalPRApprovalSettings reports External PR Approval settings given to another
// control. The API would store and ignore them.
func rejectExternalPRApprovalSettings(controlName string, settings types.Object, diags *diag.Diagnostics) {
	attrs := settings.Attributes()
	names := append([]string{approvalsRequiredAttr, ignoreBotApprovalsAttr, requireWriteCollaboratorApprovalAttr}, externalPRApprovalListAttrs...)
	for _, name := range names {
		if isSet(attrs[name]) {
			diags.AddError(
				"can't provide "+name,
				name+" is only applicable to the "+externalPRApprovalControl+" control, not "+controlName,
			)
		}
	}
}

// planExternalPRApprovalDefaults sets, in the planned attributes of a settings block, the
// settings with a default that config leaves out: the default on the External PR Approval
// control, null on any other. Without this Terraform plans them as "(known after apply)" or
// carries over the prior value.
func planExternalPRApprovalDefaults(controlName string, config, planned map[string]attr.Value) {
	null := nullControlSettings()
	for name, value := range externalPRApprovalDefaults() {
		if v := config[name]; v != nil && !v.IsNull() {
			continue
		}
		if controlName != externalPRApprovalControl {
			value = null[name]
		}
		planned[name] = value
	}
}

// externalPRApprovalSettingsToAPI returns the full settings to send. The API replaces the
// stored settings, so every one is sent, whether or not it is configured and whether or not
// the control is enabled.
func externalPRApprovalSettingsToAPI(settings types.Object) map[string]any {
	attrs := settings.Attributes()
	values := externalPRApprovalDefaults()
	for name := range values {
		if isSet(attrs[name]) {
			values[name] = attrs[name]
		}
	}

	out := make(map[string]any, len(values)+len(externalPRApprovalListAttrs))
	for name, value := range values {
		switch v := value.(type) {
		case types.Int64:
			out[name] = v.ValueInt64()
		case types.Bool:
			out[name] = v.ValueBool()
		}
	}
	for _, name := range externalPRApprovalListAttrs {
		items := []string{}
		if list, ok := attrs[name].(types.List); ok {
			for _, item := range list.Elements() {
				if v, ok := item.(types.String); ok && isSet(v) {
					items = append(items, v.ValueString())
				}
			}
		}
		out[name] = items
	}
	return out
}

// externalPRApprovalSettingsFromAPI builds the settings object from the stored settings. A
// setting that is missing or has the wrong type gets its default, the same as the check reads
// it, and an empty list is null.
func externalPRApprovalSettingsFromAPI(settings map[string]any) types.Object {
	attrs := nullControlSettings()
	for name, value := range externalPRApprovalDefaults() {
		attrs[name] = value
	}

	// Numbers are int64 when built from a request and float64 when decoded from JSON.
	switch v := settings[approvalsRequiredAttr].(type) {
	case int64:
		attrs[approvalsRequiredAttr] = types.Int64Value(v)
	case float64:
		attrs[approvalsRequiredAttr] = types.Int64Value(int64(v))
	}
	for _, name := range []string{ignoreBotApprovalsAttr, requireWriteCollaboratorApprovalAttr} {
		if v, ok := settings[name].(bool); ok {
			attrs[name] = types.BoolValue(v)
		}
	}
	for _, name := range externalPRApprovalListAttrs {
		var items []attr.Value
		switch list := settings[name].(type) {
		case []string:
			for _, item := range list {
				items = append(items, types.StringValue(item))
			}
		case []any:
			for _, item := range list {
				if v, ok := item.(string); ok {
					items = append(items, types.StringValue(v))
				}
			}
		}
		if len(items) > 0 {
			attrs[name] = types.ListValueMust(types.StringType, items)
		}
	}
	return types.ObjectValueMust(controlSettingsAttrTypes(), attrs)
}
