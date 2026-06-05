import boto3
from botocore.config import Config
from .config import settings

def get_s3_client():
    return boto3.client(
        "s3",
        endpoint_url=settings.S3_ENDPOINT_URL,
        region_name=settings.S3_REGION_NAME,
        aws_access_key_id=settings.S3_ACCESS_KEY_ID,
        aws_secret_access_key=settings.S3_SECRET_ACCESS_KEY,
        config=Config(signature_version="s3v4")
    )

def generate_presigned_url(client_method: str, params: dict, expires_in: int = 3600) -> str:
    s3_client = get_s3_client()
    return s3_client.generate_presigned_url(
        ClientMethod=client_method,
        Params=params,
        ExpiresIn=expires_in
    )
