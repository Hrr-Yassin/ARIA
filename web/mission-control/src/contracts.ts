// Enumerations the backend serves. tests/test_mission_control_contract.py keeps every list equal to
// its Python definition, so the interface renders only states and controls the server can produce.
export const policyDecisions = ['allowed', 'approval_required', 'denied', 'unavailable'] as const
export const reasonSources = ['engagement', 'profile', 'owner', 'program', 'worker', 'adapter', 'budget', 'provider', 'data_policy'] as const
export const adapterLifecycle = ['registered', 'unavailable', 'available', 'running'] as const
export const adapterInstallation = ['not_installed', 'advertised', 'installed'] as const
export const adapterExecution = ['idle', 'running', 'completed', 'failed', 'cancelled', 'unknown'] as const
export const campaignControls = ['start', 'pause', 'resume', 'cancel', 'restart'] as const
export const campaignGoals = ['discovery', 'http_check', 'web_mapping'] as const
export const riskThresholds = ['green_only', 'green_orange', 'manual'] as const
export const errorOrigins = ['provider', 'model_output', 'budget', 'policy', 'configuration', 'application'] as const
export const taskStates = ['queued', 'running', 'awaiting_review', 'blocked', 'completed', 'cancelled', 'failed', 'analyzed'] as const
export const agentRoles = ['recon', 'scan', 'vuln', 'web_intel', 'correlation', 'report'] as const
export const openTaskStates = ['queued', 'running', 'awaiting_review', 'blocked'] as const

export type PolicyDecision = typeof policyDecisions[number]
export type CampaignControl = typeof campaignControls[number]
export type ErrorOrigin = typeof errorOrigins[number]

export const decisionLabels: Record<PolicyDecision, string> = {
  allowed: 'Allowed', approval_required: 'Needs approval', denied: 'Denied by policy', unavailable: 'Unavailable at runtime'
}
export const originLabels: Record<ErrorOrigin, string> = {
  provider: 'Provider failure', model_output: 'Model output rejected', budget: 'Budget denial', policy: 'Policy denial',
  configuration: 'Configuration required', application: 'Application fault'
}
export const roleLabels: Record<string, string> = {
  coordinator: 'Coordinator', recon: 'Reconnaissance', scan: 'Scanning', vuln: 'Vulnerability analysis',
  web_intel: 'Web intelligence', correlation: 'Correlation & review', report: 'Reporting'
}
