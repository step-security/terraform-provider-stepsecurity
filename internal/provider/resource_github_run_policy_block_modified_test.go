package provider

import (
	"context"
	"testing"

	fwdatasource "github.com/hashicorp/terraform-plugin-framework/datasource"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
)

// testBlockModifiedPlan is a secrets policy with secrets_block_all_modified_workflows set to on.
func testBlockModifiedPlan(on bool) githubRunPolicyResourceModel {
	plan := testPropertyScopedPlan(types.ListNull(repoPropertyFilterObjectType))
	plan.PolicyConfig = testRunPolicyConfigObjectValue(policyConfigModel{
		Owner:                            types.StringValue("test-org"),
		Name:                             types.StringValue("Tier 1 Policy"),
		EnableActionPolicy:               types.BoolValue(false),
		AllowedActions:                   types.MapNull(types.StringType),
		EnableHardenRunnerPolicy:         types.BoolValue(false),
		HardenRunnerTargetLabels:         types.SetNull(types.StringType),
		HardenRunnerCustomActions:        types.SetNull(types.StringType),
		EnableRunsOnPolicy:               types.BoolValue(false),
		DisallowedRunnerLabels:           types.SetNull(types.StringType),
		EnableSecretsPolicy:              types.BoolValue(true),
		EnableCompromisedActionsPolicy:   types.BoolValue(false),
		IsDryRun:                         types.BoolValue(true),
		ExemptedUsers:                    types.SetNull(types.StringType),
		SecretsBlockAllModifiedWorkflows: types.BoolValue(on),
	})
	return plan
}

func testBlockModifiedResponse(on bool) *stepsecurityapi.RunPolicy {
	policy := testPolicyResponse(nil)
	policy.PolicyConfig.SecretsBlockAllModifiedWorkflows = on
	return policy
}

func stateBlockModified(t *testing.T, state tfsdk.State) types.Bool {
	t.Helper()
	ctx := context.Background()
	var model githubRunPolicyResourceModel
	require.False(t, state.Get(ctx, &model).HasError())
	var config policyConfigModel
	require.False(t, model.PolicyConfig.As(ctx, &config, basetypes.ObjectAsOptions{}).HasError())
	return config.SecretsBlockAllModifiedWorkflows
}

// The flag reaches the API on create and update and comes back into state, turned on
// and then off again.
func TestGithubRunPolicyResource_SecretsBlockAllModifiedWorkflowsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mockClient := &stepsecurityapi.MockStepSecurityClient{}
	mockClient.
		On("CreateRunPolicy", mock.Anything, "test-org", mock.MatchedBy(func(req stepsecurityapi.CreateRunPolicyRequest) bool {
			return req.PolicyConfig.EnableSecretsPolicy && req.PolicyConfig.SecretsBlockAllModifiedWorkflows
		})).
		Return(testBlockModifiedResponse(true), nil).
		Once()
	mockClient.
		On("UpdateRunPolicy", mock.Anything, "test-org", "policy-123", mock.MatchedBy(func(req stepsecurityapi.UpdateRunPolicyRequest) bool {
			return req.PolicyConfig.EnableSecretsPolicy && !req.PolicyConfig.SecretsBlockAllModifiedWorkflows
		})).
		Return(testBlockModifiedResponse(false), nil).
		Once()

	r := &githubRunPolicyResource{client: mockClient}

	createResp := &fwresource.CreateResponse{State: tfsdk.State{Schema: testGithubRunPolicyResourceSchema(t)}}
	r.Create(ctx, fwresource.CreateRequest{Plan: testGithubRunPolicyPlan(t, testBlockModifiedPlan(true))}, createResp)
	require.False(t, createResp.Diagnostics.HasError(), "diagnostics: %v", createResp.Diagnostics)
	assert.True(t, stateBlockModified(t, createResp.State).ValueBool(), "enabled flag must be stored in state after create")

	off := testBlockModifiedPlan(false)
	updateResp := &fwresource.UpdateResponse{State: tfsdk.State{Schema: testGithubRunPolicyResourceSchema(t)}}
	r.Update(ctx, fwresource.UpdateRequest{
		Config: testGithubRunPolicyConfig(t, off),
		Plan:   testGithubRunPolicyPlan(t, off),
		State:  testGithubRunPolicyState(t, testBlockModifiedPlan(true)),
	}, updateResp)
	require.False(t, updateResp.Diagnostics.HasError(), "diagnostics: %v", updateResp.Diagnostics)
	flag := stateBlockModified(t, updateResp.State)
	assert.False(t, flag.IsNull(), "disabled flag must read back as false, not null")
	assert.False(t, flag.ValueBool(), "disabled flag must be stored in state after update")

	mockClient.AssertExpectations(t)
}

// The data source exposes the flag of each policy as the API returns it.
func TestGithubRunPoliciesDataSource_ReadMapsSecretsBlockAllModifiedWorkflows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mockClient := &stepsecurityapi.MockStepSecurityClient{}
	mockClient.On("ListRunPolicies", mock.Anything, "test-org").
		Return([]stepsecurityapi.RunPolicy{*testBlockModifiedResponse(true), *testBlockModifiedResponse(false)}, nil).
		Once()

	d := &githubRunPoliciesDataSource{client: mockClient}
	req := fwdatasource.ReadRequest{
		Config: testGithubRunPoliciesDataSourceConfigValue(t, githubRunPoliciesDataSourceModel{
			Owner:       types.StringValue("test-org"),
			RunPolicies: types.ListNull(types.ObjectType{AttrTypes: testRunPolicyDataSourceAttrTypes()}),
		}),
	}
	resp := &fwdatasource.ReadResponse{State: tfsdk.State{Schema: testGithubRunPoliciesDataSourceSchema(t)}}
	d.Read(ctx, req, resp)
	require.False(t, resp.Diagnostics.HasError(), "diagnostics: %v", resp.Diagnostics)
	mockClient.AssertExpectations(t)

	var state githubRunPoliciesDataSourceModel
	require.False(t, resp.State.Get(ctx, &state).HasError())
	var entries []githubRunPolicyDataSourceEntryModel
	require.False(t, state.RunPolicies.ElementsAs(ctx, &entries, false).HasError())
	require.Len(t, entries, 2)

	var enabled, disabled githubRunPolicyDataSourcePolicyConfigModel
	require.False(t, entries[0].PolicyConfig.As(ctx, &enabled, basetypes.ObjectAsOptions{}).HasError())
	require.False(t, entries[1].PolicyConfig.As(ctx, &disabled, basetypes.ObjectAsOptions{}).HasError())
	assert.True(t, enabled.SecretsBlockAllModifiedWorkflows.ValueBool())
	assert.False(t, disabled.SecretsBlockAllModifiedWorkflows.IsNull(), "a disabled flag reads back as false, not null")
	assert.False(t, disabled.SecretsBlockAllModifiedWorkflows.ValueBool())
}
