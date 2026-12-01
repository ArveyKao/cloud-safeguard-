package capcatalog

import "github.com/arveykao/cloud-safeguard/internal/model"

// The hand-kept lists behind product access (CONTRACT §17.15). With
// service-wide keys these lists are the safety boundary: an action missing
// here is allowed at the level the cloud's own labels give it. Add to them
// whenever an action can give a shell, run code, or reveal or create a
// credential. TestNeverListNamesRealActions keeps every entry spelled the way
// the catalog spells it.

// neverServices may not appear in any key, at any level: identity, accounts
// and organizations, and billing and payment.
var neverServices = map[model.ProviderType]map[string]bool{
	model.ProviderAWS: {
		"iam": true, "organizations": true, "account": true, "sso": true, "sso-directory": true,
		"sso-oauth": true, "identitystore": true, "identitystore-auth": true, "signin": true, "sts": true,
		"aws-portal": true, "payments": true, "purchase-orders": true, "tax": true, "invoicing": true,
		"billing": true, "consolidatedbilling": true, "access-analyzer": true,
		"rolesanywhere": true, "cognito-identity": true, "sso-admin": true,
	},
	model.ProviderAliyun: {
		"ram": true, "sts": true, "ims": true, "cloudsso": true, "resourcemanager": true,
		"bss": true, "bssapi": true, "rdc": true,
	},
}

// readOnlyServices can be read but never changed through CSG: the audit trail
// must not be switched off or edited by the agents it records.
var readOnlyServices = map[model.ProviderType]map[string]bool{
	model.ProviderAWS:    {"cloudtrail": true, "cloudtrail-data": true, "config": true, "guardduty": true, "securityhub": true},
	model.ProviderAliyun: {"actiontrail": true, "sas": true, "config": true},
}

// neverActions give a shell or console on an existing machine, run code with
// the permissions of an existing role, or create a way in. An existing
// instance, function or stack may carry a role, so any of these would be a
// way around the IAM prohibition (CONTRACT §16.3).
var neverActions = map[model.ProviderType]map[string]bool{model.ProviderAWS: {
	// Shells and commands on instances and containers.
	"ssm:SendCommand": true, "ssm:StartSession": true, "ssm:ResumeSession": true,
	"ssm:StartAutomationExecution": true, "ssm:StartChangeRequestExecution": true,
	"ssm:CreateAssociation": true, "ssm:UpdateAssociation": true, "ssm:CreateDocument": true,
	"ssm:UpdateDocument": true, "ssm:PutParameter": true,
	"ec2-instance-connect:SendSSHPublicKey": true, "ec2-instance-connect:SendSerialConsoleSSHPublicKey": true,
	"ec2-instance-connect:OpenTunnel": true,
	"ec2:ModifyInstanceAttribute":     true, "ec2:GetPasswordData": true, "ec2:CreateLaunchTemplateVersion": true,
	"ec2:ModifyLaunchTemplate": true, "ec2:ReplaceIamInstanceProfileAssociation": true,
	"ec2:AssociateIamInstanceProfile": true, "ec2:CreateReplaceRootVolumeTask": true,
	"ecs:ExecuteCommand": true, "ecs:RegisterTaskDefinition": true, "ecs:UpdateService": true,
	"ecs:RunTask": true, "ecs:StartTask": true,
	"lightsail:GetInstanceAccessDetails": true, "lightsail:DownloadDefaultKeyPair": true,
	"lightsail:GetRelationalDatabaseMasterUserPassword": true,
	// AWS: code that runs with an existing role.
	"lambda:UpdateFunctionCode": true, "lambda:UpdateFunctionConfiguration": true,
	"lambda:PublishLayerVersion": true, "lambda:CreateFunctionUrlConfig": true,
	"lambda:UpdateFunctionUrlConfig": true,
	"codebuild:StartBuild":           true, "codebuild:StartBuildBatch": true, "codebuild:RetryBuild": true,
	"codebuild:RetryBuildBatch": true, "codebuild:UpdateProject": true, "codebuild:StartSandbox": true,
	"codebuild:StartCommandExecution": true,
	"glue:UpdateDevEndpoint":          true, "glue:UpdateJob": true, "glue:StartJobRun": true,
	"glue:RunStatement": true, "glue:UpdateTrigger": true, "glue:StartTrigger": true, "glue:CreateTrigger": true,
	"glue:StartWorkflowRun":                        true,
	"sagemaker:CreatePresignedNotebookInstanceUrl": true, "sagemaker:CreatePresignedDomainUrl": true,
	"sagemaker:UpdateNotebookInstance": true, "sagemaker:UpdateNotebookInstanceLifecycleConfig": true,
	"states:UpdateStateMachine": true, "states:StartExecution": true, "states:StartSyncExecution": true,
	"datapipeline:PutPipelineDefinition": true, "datapipeline:ActivatePipeline": true,
	"cloudformation:CreateStack": true, "cloudformation:UpdateStack": true,
	"cloudformation:CreateChangeSet": true, "cloudformation:ExecuteChangeSet": true,
	"cloudformation:CreateStackSet": true, "cloudformation:UpdateStackSet": true,
	"cloudformation:CreateStackInstances": true, "cloudformation:UpdateStackInstances": true,
	"cloudformation:ContinueUpdateRollback": true,
	"apprunner:UpdateService":               true, "elasticbeanstalk:UpdateEnvironment": true,
	"elasticbeanstalk:UpdateConfigurationTemplate": true,
	"airflow:CreateCliToken":                       true, "airflow:CreateWebLoginToken": true,
	"emr-containers:StartJobRun": true, "elasticmapreduce:AddJobFlowSteps": true,
	"batch:SubmitJob": true, "batch:RegisterJobDefinition": true,
	"eks:CreateAccessEntry": true, "eks:AssociateAccessPolicy": true, "eks:UpdateAccessEntry": true,
	"cloud9:CreateEnvironmentSSH": true, "cloud9:ActivateEC2Remote": true,
}, model.ProviderAliyun: {
	// Shells, commands, passwords and keys on instances.
	"ecs:ModifyInstanceAttribute": true, "ecs:InvokeCommand": true, "ecs:RunCommand": true,
	"ecs:SendFile": true, "ecs:StartTerminalSession": true, "ecs:CreateCommand": true,
	"ecs:ModifyCommand": true, "ecs:AttachKeyPair": true, "ecs:ReplaceSystemDisk": true,
	"ecs:ModifyInstanceVncPasswd": true, "ecs:ReInitDisk": true, "ecs:DescribeInstanceVncUrl": true,
	"ecs:ModifyLaunchTemplateDefaultVersion": true, "ecs:CreateLaunchTemplateVersion": true,
	"oos:StartExecution": true, "oos:UpdateTemplate": true, "oos:CreateTemplate": true,
	"oos:UpdateParameter": true, "oos:UpdateSecretParameter": true,
	"fc:UpdateFunction": true, "fc:CreateFunction": true,
	"ros:CreateStack": true, "ros:UpdateStack": true, "ros:ContinueCreateStack": true,
	"ros:CreateChangeSet": true, "ros:ExecuteChangeSet": true, "ros:CreateStackGroup": true,
	"ros:UpdateStackGroup": true, "ros:CreateStackInstances": true, "ros:UpdateStackInstances": true,
	"swas-open:LoginInstance": true, "swas-open:RunCommand": true, "swas-open:UpdateInstanceAttribute": true,
	"swas-open:ResetSystem":            true,
	"cs:DescribeClusterUserKubeconfig": true,
}}

// secretReads are reads that return a secret or what protects one. They are
// allowed only at full, which always waits for a person's approval.
var secretReads = map[model.ProviderType]map[string]bool{model.ProviderAWS: {
	"secretsmanager:GetSecretValue": true, "secretsmanager:BatchGetSecretValue": true,
	"ssm:GetParameter": true, "ssm:GetParameters": true, "ssm:GetParametersByPath": true,
	"ssm:GetParameterHistory": true,
	"lambda:GetFunction":      true, "lambda:GetFunctionConfiguration": true, "lambda:GetLayerVersion": true,
	"ec2:DescribeInstanceAttribute": true, "ec2:GetLaunchTemplateData": true,
	"ec2:DescribeLaunchTemplateVersions": true, "ec2:GetConsoleOutput": true,
	"ecs:DescribeTaskDefinition": true, "codebuild:BatchGetProjects": true,
	"glue:GetConnection": true, "glue:GetJobRun": true, "glue:GetJobRuns": true, "glue:GetTrigger": true,
	"glue:GetTriggers": true, "glue:BatchGetJobs": true, "glue:BatchGetTriggers": true, "glue:GetConnections": true, "glue:GetJob": true, "glue:GetJobs": true,
	"ecr:GetAuthorizationToken": true, "rds:DownloadDBLogFilePortion": true,
	"elasticbeanstalk:DescribeConfigurationSettings": true, "states:DescribeStateMachine": true,
	"cloudformation:GetTemplate": true, "kms:Decrypt": true,
}, model.ProviderAliyun: {
	"kms:GetSecretValue": true, "kms:Decrypt": true,
	"oos:GetSecretParameter": true, "oos:GetSecretParameters": true, "oos:GetSecretParametersByPath": true,
	"ecs:DescribeUserData": true, "fc:GetFunctionCode": true, "fc:GetFunction": true,
	"ros:GetTemplate": true,
}}

// roleOnlyDeny is denied by the cloud role in addition to everything above.
// No key allows these anyway (they are permission changes or audit-trail
// changes); denying them in the role as well limits what a leaked broker key
// could do with the role directly: switch off the audit trail, or open a
// resource to other accounts or the public.
var roleOnlyDeny = map[model.ProviderType][]string{
	model.ProviderAWS: {
		"ram:*",
		"cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
		"cloudtrail:DeleteEventDataStore", "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
		"config:DeleteDeliveryChannel", "guardduty:DeleteDetector", "guardduty:UpdateDetector",
		"securityhub:DisableSecurityHub",
		"s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl", "s3:PutBucketPublicAccessBlock",
		"s3:PutAccountPublicAccessBlock", "kms:PutKeyPolicy", "kms:CreateGrant", "lambda:AddPermission",
		"ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute", "rds:ModifyDBSnapshotAttribute",
		"rds:ModifyDBClusterSnapshotAttribute", "ecr:SetRepositoryPolicy", "sns:AddPermission",
		"sqs:AddPermission", "secretsmanager:PutResourcePolicy",
	},
	model.ProviderAliyun: {
		"actiontrail:StopLogging", "actiontrail:DeleteTrail", "actiontrail:UpdateTrail",
		"oss:PutBucketPolicy", "oss:PutBucketAcl", "oss:PutObjectAcl", "ecs:ModifyImageSharePermission",
		"ecs:ModifySnapshotAttribute",
	},
}
