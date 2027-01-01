"""
The CloudFormation template for the agents, as JSON on stdout.

    python template.py --bucket B --key agents/….zip --directory https://xcp.one \\
        --gateways use1.xcp.one,… --every 900 > template.json
"""
from __future__ import annotations

import argparse
import json
from typing import Any

from probes import AGENTS, OWN_ROLE

ROOT = "/xcp/agents"


def _role(service: str, statements: list[dict[str, Any]], who: Any = None) -> dict[str, Any]:
    trust: dict[str, Any] = {"Effect": "Allow", "Action": "sts:AssumeRole",
                             "Principal": {"AWS": who} if who else {"Service": service}}
    if not who:
        trust["Condition"] = {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}}
    return {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [trust]},
        "Policies": [{"PolicyName": "own", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": statements}}]}}


def _sub(text: str) -> dict[str, str]:
    return {"Fn::Sub": text}


def _parameter(path: str) -> dict[str, str]:
    return _sub(f"arn:${{AWS::Partition}}:ssm:${{AWS::Region}}:${{AWS::AccountId}}:parameter{ROOT}/{path}")


def template(bucket: str, key: str, directory: str, gateways: str, every: int) -> dict[str, Any]:
    if not 300 <= every <= 86400 or every % 60:
        raise SystemExit("--every must be whole minutes, from 5 minutes to a day")
    if not directory.startswith("https://") or directory.endswith("/"):
        raise SystemExit("--directory must be an https:// address without a slash at the end")
    out: dict[str, Any] = {}
    for name in AGENTS:
        n = "".join(p.capitalize() for p in name.split("-"))
        env = {"AGENT": name, "DIRECTORY": directory, "GATEWAYS": gateways, "EVERY": str(every),
               "PARAMETERS": ROOT}
        may: list[dict[str, Any]] = [
            # Its own key, and the one they all enter a gateway with. No other agent's.
            {"Effect": "Allow", "Action": "ssm:GetParameter",
             "Resource": [_parameter("signing-key"), _parameter(name), _parameter(f"{name}/*")]},
            {"Effect": "Allow", "Action": "ssm:PutParameter",
             "Resource": [_parameter(name), _parameter(f"{name}/*")]},
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": _sub(f"arn:${{AWS::Partition}}:s3:::{bucket}/{key}")},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                                           "logs:DescribeLogStreams", "logs:CreateLogGroup"],
             "Resource": _sub("arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:"
                              f"log-group:/aws/bedrock-agentcore/runtimes/xcp_{name.replace('-', '_')}-*")}]
        if name == OWN_ROLE:
            # What AWS's server may do is what this role may do: nothing but sign in.
            out["AwsToken"] = _role("", [{
                "Effect": "Allow", "Action": "signin:CreateOAuth2Token",
                "Resource": _sub("arn:${AWS::Partition}:signin:*:*:service-principal/aws-mcp.amazonaws.com"),
                "Condition": {"StringEquals": {"signin:OAuthGrantType": "client_credentials"}}}],
                who={"Fn::GetAtt": [f"{n}Role", "Arn"]})
            # By name, since each of the two would otherwise have to be made first.
            may.append({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": _sub(
                "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${AWS::StackName}-AwsToken-*")})
            env["TOKEN_ROLE"] = {"Fn::GetAtt": ["AwsToken", "Arn"]}       # type: ignore[assignment]
        out[f"{n}Role"] = _role("bedrock-agentcore.amazonaws.com", may)
        out[f"{n}Agent"] = {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {
            "AgentRuntimeName": f"xcp_{name.replace('-', '_')}",
            "Description": f"Synthetic check of {name} through the XCP gateways. Reads only.",
            "RoleArn": {"Fn::GetAtt": [f"{n}Role", "Arn"]},
            "AgentRuntimeArtifact": {"CodeConfiguration": {
                "Code": {"S3": {"Bucket": bucket, "Prefix": key}},
                "Runtime": "PYTHON_3_13", "EntryPoint": ["main.py"]}},
            "NetworkConfiguration": {"NetworkMode": "PUBLIC"}, "ProtocolConfiguration": "HTTP",
            # The shortest there is: it is billed until it ends.
            "LifecycleConfiguration": {"IdleRuntimeSessionTimeout": 60, "MaxLifetime": 300},
            "EnvironmentVariables": env, "Tags": {"xcp": "monitor"}}}
        out[f"{n}Logs"] = {"Type": "AWS::Logs::LogGroup", "Properties": {
            "LogGroupName": _sub(f"/aws/bedrock-agentcore/runtimes/${{{n}Agent.AgentRuntimeId}}-DEFAULT"),
            "RetentionInDays": 30}}
        out[f"{n}Schedule"] = {"Type": "AWS::Scheduler::Schedule", "DependsOn": f"{n}Logs", "Properties": {
            "Description": f"Checks {name}", "State": "ENABLED",
            "ScheduleExpression": f"rate({every // 60} minutes)",
            # Spread out, so that they don't all ask at once.
            "FlexibleTimeWindow": {"Mode": "FLEXIBLE", "MaximumWindowInMinutes": max(1, every // 180)},
            "Target": {
                "Arn": _sub("arn:${AWS::Partition}:scheduler:::aws-sdk:bedrockagentcore:invokeAgentRuntime"),
                "RoleArn": {"Fn::GetAtt": ["Starter", "Arn"]},
                "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
                "Input": _sub(json.dumps({
                    "AgentRuntimeArn": f"${{{n}Agent.AgentRuntimeArn}}", "ContentType": "application/json",
                    "RuntimeSessionId": f"xcp-{name}-<aws.scheduler.execution-id>", "Payload": "{}"}))}}}
    out["Starter"] = _role("scheduler.amazonaws.com", [{
        "Effect": "Allow", "Action": "bedrock-agentcore:InvokeAgentRuntime", "Resource": _sub(
            "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:runtime/xcp_*")}])
    return {"AWSTemplateFormatVersion": "2010-09-09",
            "Description": "XCP: agents that check the integrations through the gateways",
            "Resources": out}


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__)
    for f in ("bucket", "key", "directory", "gateways"):
        a.add_argument(f"--{f}", required=True)
    a.add_argument("--every", type=int, default=900)
    x = a.parse_args()
    print(json.dumps(template(x.bucket, x.key, x.directory, x.gateways, x.every),
                     indent=1))


if __name__ == "__main__":
    main()
