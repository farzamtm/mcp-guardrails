// The hosted demo. Creates the resource group and everything in it.
//
//   az deployment sub what-if --location germanywestcentral --template-file deploy/main.bicep \
//     --parameters imageDigest=sha256:<digest> apiClientId=<id> alertEmail=<address> \
//                  budgetStart=<first day of the month of the first deployment>
targetScope = 'subscription'

param location string = 'germanywestcentral'
param resourceGroupName string = 'rg-mcp-guardrails-demo'

@description('Public container image built from deploy/Dockerfile, without a tag.')
param imageName string = 'ghcr.io/farzamtm/mcp-guardrails-demo'

@description('Digest of the image, sha256:... A tag could be moved to another image.')
@minLength(71)
@maxLength(71)
param imageDigest string

@description('Client ID of the API app registration; see sign-in.md.')
param apiClientId string

@description('Where budget alerts are sent.')
param alertEmail string

@description('Monthly amount, in the billing currency, the alerts are measured against.')
param budgetAmount int = 5

@description('First day of the budget, YYYY-MM-01. Keep the first value on later deployments.')
param budgetStart string

resource group 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
}

module app 'app.bicep' = {
  name: 'app'
  scope: group
  params: {
    location: location
    image: '${imageName}@${imageDigest}'
    apiClientId: apiClientId
    alertEmail: alertEmail
    budgetAmount: budgetAmount
    budgetStart: budgetStart
  }
}

output url string = app.outputs.url
