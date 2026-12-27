// The resources of the demo, deployed into its resource group by main.bicep.
param location string
param image string
param apiClientId string
param alertEmail string
param budgetAmount int
param budgetStart string

var appName = 'mcp-guardrails-demo'
var shareName = 'data'

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${appName}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    // A ceiling on what a noisy or abused app can cost in log ingestion.
    workspaceCapping: { dailyQuotaGb: json('0.1') }
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'mcpg${uniqueString(resourceGroup().id)}'
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
  }

  resource files 'fileServices' = {
    name: 'default'

    resource share 'shares' = {
      name: shareName
      properties: { shareQuota: 1 }
    }
  }
}

resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${appName}-env'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }

  // Audit log, daily counts and pins: what has to outlive a sleeping app.
  resource data 'storages' = {
    name: shareName
    properties: {
      azureFile: {
        accountName: storage.name
        accountKey: storage.listKeys().keys[0].value
        shareName: shareName
        accessMode: 'ReadWrite'
      }
    }
    dependsOn: [storage::files::share]
  }
}

var policy = replace(
  replace(replace(loadTextContent('policy.yaml'), 'TENANT_ID', tenant().tenantId), 'API_CLIENT_ID', apiClientId),
  'app-host.invalid',
  '${appName}.${environment.properties.defaultDomain}'
)

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: appName
  location: location
  properties: {
    managedEnvironmentId: environment.id
    configuration: {
      // The proxy speaks plain HTTP; TLS ends here.
      ingress: {
        external: true
        targetPort: 8080
        allowInsecure: false
      }
      secrets: [
        { name: 'policy', value: policy }
      ]
    }
    template: {
      containers: [
        {
          name: 'proxy'
          image: image
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'GUARDRAILS_POLICY', value: '/etc/guardrails-deploy/policy.yaml' }
            // Not read by anything: a changed secret alone does not start a new
            // revision, so a changed policy would not take effect.
            { name: 'POLICY_FINGERPRINT', value: uniqueString(policy) }
          ]
          volumeMounts: [
            { volumeName: 'policy', mountPath: '/etc/guardrails-deploy' }
            { volumeName: shareName, mountPath: '/data' }
          ]
        }
      ]
      volumes: [
        {
          name: 'policy'
          storageType: 'Secret'
          secrets: [{ secretRef: 'policy', path: 'policy.yaml' }]
        }
        {
          name: shareName
          storageType: 'AzureFile'
          storageName: environment::data.name
          // Owned by the image's user. nobrl because byte-range locks fail on
          // SMB; the image sets GUARDRAILS_BUDGET_STORAGE=network, which locks
          // without them.
          mountOptions: 'uid=1000,gid=1000,dir_mode=0770,file_mode=0660,nobrl'
        }
      ]
      // Sleeps when idle. One is enough, and the per-caller limit is counted in
      // memory. Not a guarantee: two overlap while a new revision takes over.
      scale: {
        minReplicas: 0
        maxReplicas: 1
      }
    }
  }
}

resource budget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: '${appName}-budget'
  properties: {
    category: 'Cost'
    amount: budgetAmount
    timeGrain: 'Monthly'
    timePeriod: { startDate: budgetStart }
    notifications: {
      actual: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        contactEmails: [alertEmail]
      }
      forecast: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        thresholdType: 'Forecasted'
        contactEmails: [alertEmail]
      }
    }
  }
}

output url string = 'https://${app.properties.configuration.ingress.fqdn}/mcp'
