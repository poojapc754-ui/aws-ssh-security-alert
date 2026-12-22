# Automated AWS Security Alerting System

Sends an email when a security group rule opens SSH (port 22)
to the whole internet.

## Flow
CloudTrail → EventBridge → Lambda → SNS → Email

## Services
CloudTrail, EventBridge, Lambda (Python 3.14), SNS, IAM

## Setup
1. Create a CloudTrail trail.
2. Create an SNS topic and confirm an email subscription.
3. Create the Lambda function, set TOPIC_ARN and allow sns:Publish.
4. Create an EventBridge rule with event-pattern.json.

## Testing
Added SSH from 0.0.0.0/0 to a test security group and
received the alert email.
