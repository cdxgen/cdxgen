import boto3

client = boto3.client("bedrock-runtime")
PROFILE = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-haiku-20241022-v1:0"
client.converse(modelId=PROFILE, messages=[])
client.converse(
    modelId="arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/a1b2c3d4e5f6",
    messages=[],
)
