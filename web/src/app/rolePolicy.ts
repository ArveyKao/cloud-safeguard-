// The IAM/RAM setup a supervisor does once per cloud account. docs/QUICKSTART.md
// Part 2 points here for the role permissions policy; a Go test keeps the
// deny lists in step with RoleDenyActions.

/** The RAM/IAM role Cloud Safeguard assumes. */
export const ROLE_NAME = 'cloud-safeguard'
/** The RAM/IAM user whose AccessKey Cloud Safeguard stores. */
export const BROKER_USER = 'cloud-safeguard-broker'

export const roleArn = (accountId: string) => `acs:ram::${accountId}:role/${ROLE_NAME}`

/**
 * The role allows every product; it denies identity, accounts, billing, STS
 * credential actions and actions that give a shell or run code. Each key
 * Cloud Safeguard hands out is then narrowed to one product and level.
 * Order must match RoleDenyActions(aliyun) exactly (capcatalog test).
 */
export const ROLE_DENY = [
  'actiontrail:DeleteTrail', 'actiontrail:StopLogging', 'actiontrail:UpdateTrail', 'bss:*',
  'bssapi:*', 'cloudsso:*', 'cs:DescribeClusterUserKubeconfig', 'ecs:AttachKeyPair',
  'ecs:CreateCommand', 'ecs:CreateLaunchTemplateVersion', 'ecs:DescribeInstanceVncUrl',
  'ecs:InvokeCommand', 'ecs:ModifyCommand', 'ecs:ModifyImageSharePermission',
  'ecs:ModifyInstanceAttribute', 'ecs:ModifyInstanceVncPasswd',
  'ecs:ModifyLaunchTemplateDefaultVersion', 'ecs:ModifySnapshotAttribute', 'ecs:ReInitDisk',
  'ecs:ReplaceSystemDisk', 'ecs:RunCommand', 'ecs:SendFile', 'ecs:StartTerminalSession',
  'fc:CreateFunction', 'fc:UpdateFunction', 'ims:*', 'oos:CreateTemplate', 'oos:StartExecution',
  'oos:UpdateParameter', 'oos:UpdateSecretParameter', 'oos:UpdateTemplate', 'oss:PutBucketAcl',
  'oss:PutBucketPolicy', 'oss:PutObjectAcl', 'ram:*', 'rdc:*', 'resourcemanager:*',
  'ros:ContinueCreateStack', 'ros:CreateChangeSet', 'ros:CreateStack', 'ros:CreateStackGroup',
  'ros:CreateStackInstances', 'ros:ExecuteChangeSet', 'ros:UpdateStack', 'ros:UpdateStackGroup',
  'ros:UpdateStackInstances', 'sts:AssumeRole', 'swas-open:LoginInstance', 'swas-open:ResetSystem',
  'swas-open:RunCommand', 'swas-open:UpdateInstanceAttribute',
]

const json = (v: unknown) => JSON.stringify(v, null, 2)

/** Attached to the broker user: its only permission. */
export const brokerPolicy = (accountId: string) => json({
  Version: '1',
  Statement: [{ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: roleArn(accountId) }],
})

/** The role's trust policy: only the broker user may assume it. */
export const trustPolicy = (accountId: string) => json({
  Version: '1',
  Statement: [{
    Effect: 'Allow', Action: 'sts:AssumeRole',
    Principal: { RAM: [`acs:ram::${accountId}:user/${BROKER_USER}`] },
  }],
})

/** Attached to the role: the outer limit of every credential. */
export const rolePermissions = () => json({
  Version: '1',
  Statement: [
    { Effect: 'Allow', Action: '*', Resource: '*' },
    { Effect: 'Deny', Action: ROLE_DENY, Resource: '*' },
  ],
})

// ---- AWS (CONTRACT §17.13): an IAM user that may only assume one role ----

export const awsRoleArn = (accountId: string) => `arn:aws:iam::${accountId}:role/${ROLE_NAME}`

/**
 * Same shape as ROLE_DENY for AWS. Order must match RoleDenyActions(aws).
 */
export const AWS_ROLE_DENY = [
  'access-analyzer:*', 'account:*', 'airflow:CreateCliToken', 'airflow:CreateWebLoginToken',
  'apprunner:UpdateService', 'aws-portal:*', 'batch:RegisterJobDefinition', 'batch:SubmitJob',
  'billing:*', 'cloud9:ActivateEC2Remote', 'cloud9:CreateEnvironmentSSH',
  'cloudformation:ContinueUpdateRollback', 'cloudformation:CreateChangeSet',
  'cloudformation:CreateStack', 'cloudformation:CreateStackInstances',
  'cloudformation:CreateStackSet', 'cloudformation:ExecuteChangeSet', 'cloudformation:UpdateStack',
  'cloudformation:UpdateStackInstances', 'cloudformation:UpdateStackSet',
  'cloudtrail:DeleteEventDataStore', 'cloudtrail:DeleteTrail', 'cloudtrail:PutEventSelectors',
  'cloudtrail:StopLogging', 'cloudtrail:UpdateTrail', 'codebuild:RetryBuild',
  'codebuild:RetryBuildBatch', 'codebuild:StartBuild', 'codebuild:StartBuildBatch',
  'codebuild:StartCommandExecution', 'codebuild:StartSandbox', 'codebuild:UpdateProject',
  'cognito-identity:*', 'config:DeleteConfigurationRecorder', 'config:DeleteDeliveryChannel',
  'config:StopConfigurationRecorder', 'consolidatedbilling:*', 'datapipeline:ActivatePipeline',
  'datapipeline:PutPipelineDefinition', 'ec2-instance-connect:OpenTunnel',
  'ec2-instance-connect:SendSSHPublicKey', 'ec2-instance-connect:SendSerialConsoleSSHPublicKey',
  'ec2:AssociateIamInstanceProfile', 'ec2:CreateLaunchTemplateVersion',
  'ec2:CreateReplaceRootVolumeTask', 'ec2:GetPasswordData', 'ec2:ModifyImageAttribute',
  'ec2:ModifyInstanceAttribute', 'ec2:ModifyLaunchTemplate', 'ec2:ModifySnapshotAttribute',
  'ec2:ReplaceIamInstanceProfileAssociation', 'ecr:SetRepositoryPolicy', 'ecs:ExecuteCommand',
  'ecs:RegisterTaskDefinition', 'ecs:RunTask', 'ecs:StartTask', 'ecs:UpdateService',
  'eks:AssociateAccessPolicy', 'eks:CreateAccessEntry', 'eks:UpdateAccessEntry',
  'elasticbeanstalk:UpdateConfigurationTemplate', 'elasticbeanstalk:UpdateEnvironment',
  'elasticmapreduce:AddJobFlowSteps', 'emr-containers:StartJobRun', 'glue:CreateTrigger',
  'glue:RunStatement', 'glue:StartJobRun', 'glue:StartTrigger', 'glue:StartWorkflowRun',
  'glue:UpdateDevEndpoint', 'glue:UpdateJob', 'glue:UpdateTrigger', 'guardduty:DeleteDetector',
  'guardduty:UpdateDetector', 'iam:*', 'identitystore-auth:*', 'identitystore:*', 'invoicing:*',
  'kms:CreateGrant', 'kms:PutKeyPolicy', 'lambda:AddPermission', 'lambda:CreateFunctionUrlConfig',
  'lambda:PublishLayerVersion', 'lambda:UpdateFunctionCode', 'lambda:UpdateFunctionConfiguration',
  'lambda:UpdateFunctionUrlConfig', 'lightsail:DownloadDefaultKeyPair',
  'lightsail:GetInstanceAccessDetails', 'lightsail:GetRelationalDatabaseMasterUserPassword',
  'organizations:*', 'payments:*', 'purchase-orders:*', 'ram:*',
  'rds:ModifyDBClusterSnapshotAttribute', 'rds:ModifyDBSnapshotAttribute', 'rolesanywhere:*',
  's3:PutAccountPublicAccessBlock', 's3:PutBucketAcl', 's3:PutBucketPolicy',
  's3:PutBucketPublicAccessBlock', 's3:PutObjectAcl', 'sagemaker:CreatePresignedDomainUrl',
  'sagemaker:CreatePresignedNotebookInstanceUrl', 'sagemaker:UpdateNotebookInstance',
  'sagemaker:UpdateNotebookInstanceLifecycleConfig', 'secretsmanager:PutResourcePolicy',
  'securityhub:DisableSecurityHub', 'signin:*', 'sns:AddPermission', 'sqs:AddPermission',
  'ssm:CreateAssociation', 'ssm:CreateDocument', 'ssm:PutParameter', 'ssm:ResumeSession',
  'ssm:SendCommand', 'ssm:StartAutomationExecution', 'ssm:StartChangeRequestExecution',
  'ssm:StartSession', 'ssm:UpdateAssociation', 'ssm:UpdateDocument', 'sso-admin:*',
  'sso-directory:*', 'sso-oauth:*', 'sso:*', 'states:StartExecution', 'states:StartSyncExecution',
  'states:UpdateStateMachine', 'sts:AssumeRole*', 'sts:GetFederationToken',
  'sts:GetServiceBearerToken', 'sts:GetSessionToken', 'tax:*',
]

/** Attached to the IAM user: its only permission. */
export const awsBrokerPolicy = (accountId: string) => json({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: awsRoleArn(accountId) }],
})

/** The role's trust policy: only the IAM user may assume it. */
export const awsTrustPolicy = (accountId: string) => json({
  Version: '2012-10-17',
  Statement: [{
    Effect: 'Allow', Action: 'sts:AssumeRole',
    Principal: { AWS: `arn:aws:iam::${accountId}:user/${BROKER_USER}` },
  }],
})

/** Attached to the role: the outer limit of every credential. */
export const awsRolePermissions = () => json({
  Version: '2012-10-17',
  Statement: [
    { Effect: 'Allow', Action: '*', Resource: '*' },
    { Effect: 'Deny', Action: AWS_ROLE_DENY, Resource: '*' },
  ],
})

// ---- long-lived keys (CONTRACT §17.14): a second key per account ----

/** The managed policy every csg user is bounded by: the role's permissions. */
export const AWS_BOUNDARY_POLICY_NAME = 'cloud-safeguard-boundary'
export const awsBoundaryPolicy = awsRolePermissions

/**
 * AWS: may only manage users named csg-* under path /csg/, may only create
 * them and write their policies while they carry the fixed boundary. The
 * key's own IAM user must not be under /csg/ nor named csg-* (refused).
 */
export const awsUserAdminPolicy = (accountId: string) => {
  const users = `arn:aws:iam::${accountId}:user/csg/csg-*`
  const boundary = { StringEquals: { 'iam:PermissionsBoundary': `arn:aws:iam::${accountId}:policy/${AWS_BOUNDARY_POLICY_NAME}` } }
  return json({
    Version: '2012-10-17',
    Statement: [
      {
        Effect: 'Allow', Action: ['iam:CreateUser', 'iam:PutUserPolicy'],
        Resource: users, Condition: boundary,
      },
      {
        Effect: 'Allow',
        Action: ['iam:ListAccessKeys', 'iam:CreateAccessKey', 'iam:DeleteAccessKey', 'iam:DeleteUserPolicy', 'iam:DeleteUser'],
        Resource: users,
      },
    ],
  })
}

/**
 * Alibaba Cloud: may only manage users and policies named csg-*. The key's
 * own RAM user must not be named csg-* (refused).
 */
export const userAdminPolicy = (accountId: string) => json({
  Version: '1',
  Statement: [
    {
      Effect: 'Allow',
      Action: ['ram:CreateUser', 'ram:DeleteUser', 'ram:ListAccessKeys', 'ram:CreateAccessKey', 'ram:DeleteAccessKey'],
      Resource: `acs:ram::${accountId}:user/csg-*`,
    },
    { Effect: 'Allow', Action: ['ram:CreatePolicy', 'ram:DeletePolicy'], Resource: `acs:ram::${accountId}:policy/csg-*` },
    {
      // Both resources in one statement: only a csg policy onto a csg user.
      Effect: 'Allow', Action: ['ram:AttachPolicyToUser', 'ram:DetachPolicyFromUser'],
      Resource: [`acs:ram::${accountId}:user/csg-*`, `acs:ram::${accountId}:policy/csg-*`],
    },
  ],
})
