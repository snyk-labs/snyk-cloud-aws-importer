variable "lambda_name" {
  type = string
  description = "The name of the Lambda function which we'll deploy"
  default = "SnykCloudAccountMonitorFunction"
}

variable "snyk_api_token" {
  type = string
  description = "The API token to use when connecting to Snyk"
}

variable "account_monitor_config" {
  type = string
  description = "The JSON string which represents the account monitor configuration rules"
}

variable "lambda_package_url" {
  type = string
  description = "Optional URL of a pre-built Lambda package zip, e.g. https://github.com/snyk-labs/snyk-cloud-aws-importer/releases/latest/download/lambda-account-monitor-package.zip. When empty (default), the package is built locally with build_lambda.sh"
  default = ""
}
