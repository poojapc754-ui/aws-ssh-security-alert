import os
import boto3

sns = boto3.client("sns")

def lambda_handler(event, context):
    detail = event["detail"]
    if detail.get("errorCode"):
        return
    params = detail.get("requestParameters", {})
    for rule in params.get("ipPermissions", {}).get("items", []):
        all_traffic = rule.get("ipProtocol") == "-1"
        ssh = (rule.get("ipProtocol") == "tcp" and
               rule.get("fromPort", 0) <= 22 <= rule.get("toPort", 0))
        v4 = [r.get("cidrIp") for r in rule.get("ipRanges", {}).get("items", [])]
        v6 = [r.get("cidrIpv6") for r in rule.get("ipv6Ranges", {}).get("items", [])]
        if (all_traffic or ssh) and ("0.0.0.0/0" in v4 or "::/0" in v6):
            sns.publish(
                TopicArn=os.environ["TOPIC_ARN"],
                Subject="ALERT: SSH open to the internet",
                Message=f"Group: {params.get('groupId')}\n"
                        f"By: {detail['userIdentity'].get('arn')}\n"
                        f"From IP: {detail.get('sourceIPAddress')}")
            return
