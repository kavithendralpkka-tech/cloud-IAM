"""
====================================
Cloud App - Views
====================================
Phase-3: API views for cloud connection management

Views handle:
    - AWS credential validation using boto3
    - Connection status retrieval
"""

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
import logging

from .models import CloudConnection
from .serializers import CloudConnectSerializer, CloudConnectionSerializer
from projects.models import Project

logger = logging.getLogger(__name__)


def validate_aws_credentials(access_key: str, secret_key: str, region: str) -> dict:
    """
    Validate AWS credentials using boto3 STS GetCallerIdentity.
    
    Returns:
        dict: {
            'valid': bool,
            'message': str,
            'account_id': str (if valid)
        }
    """
    try:
        import boto3
        from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
        
        # Create STS client with provided credentials
        sts_client = boto3.client(
            'sts',
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region
        )
        
        # Call GetCallerIdentity to verify credentials
        response = sts_client.get_caller_identity()
        
        return {
            'valid': True,
            'message': f'Successfully connected to AWS account {response["Account"]}',
            'account_id': response['Account'],
            'arn': response['Arn']
        }
        
    except ClientError as e:
        error_code = e.response.get('Error', {}).get('Code', 'Unknown')
        error_message = e.response.get('Error', {}).get('Message', 'Unknown error')
        
        if error_code in ['InvalidClientTokenId', 'SignatureDoesNotMatch']:
            return {
                'valid': False,
                'message': 'Invalid AWS credentials. Please check your access key and secret key.'
            }
        elif error_code == 'AccessDenied':
            return {
                'valid': False,
                'message': 'Access denied. Please check your IAM permissions.'
            }
        else:
            return {
                'valid': False,
                'message': f'AWS error: {error_message}'
            }
            
    except NoCredentialsError:
        return {
            'valid': False,
            'message': 'No credentials provided.'
        }
        
    except EndpointConnectionError:
        return {
            'valid': False,
            'message': f'Could not connect to AWS region {region}. Please check the region name.'
        }
        
    except ImportError:
        logger.error('boto3 is not installed. Please run: pip install boto3')
        return {
            'valid': False,
            'message': 'Server configuration error: AWS SDK not installed. Contact administrator.'
        }
        
    except Exception as e:
        logger.error(f'Unexpected error validating AWS credentials: {str(e)}')
        return {
            'valid': False,
            'message': f'Unexpected error: {str(e)}'
        }


class CloudConnectView(APIView):
    """
    POST /api/cloud/connect/
    
    Validate AWS credentials and store connection if valid.
    
    Request Body:
        {
            "project_id": 1,
            "access_key": "AKIAXXXXXXXXXXXXXXXX",
            "secret_key": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "region": "us-east-1"
        }
    
    Response (200):
        {
            "success": true,
            "message": "Successfully connected to AWS account 123456789012",
            "data": {
                "is_connected": true,
                "provider": "aws",
                "region": "us-east-1"
            }
        }
    
    Response (400):
        {
            "success": false,
            "error": "Invalid AWS credentials"
        }
    """
    
    def post(self, request):
        serializer = CloudConnectSerializer(data=request.data)
        
        if not serializer.is_valid():
            # Return first validation error
            errors = serializer.errors
            first_field = next(iter(errors))
            first_error = errors[first_field][0]
            return Response({
                'success': False,
                'error': str(first_error)
            }, status=status.HTTP_400_BAD_REQUEST)
        
        project_id = serializer.validated_data['project_id']
        access_key = serializer.validated_data['access_key']
        secret_key = serializer.validated_data['secret_key']
        region = serializer.validated_data['region']
        
        # Check project exists
        try:
            project = Project.objects.get(id=project_id)
        except Project.DoesNotExist:
            return Response({
                'success': False,
                'error': 'Project not found'
            }, status=status.HTTP_404_NOT_FOUND)
        
        # Validate AWS credentials using boto3
        validation_result = validate_aws_credentials(access_key, secret_key, region)
        
        if not validation_result['valid']:
            return Response({
                'success': False,
                'error': validation_result['message']
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Store or update connection
        # NOTE: Store the actual credentials for use during scans
        # In production, these should be encrypted at rest
        connection, created = CloudConnection.objects.update_or_create(
            project=project,
            provider='aws',
            defaults={
                'access_key': access_key,
                'secret_key': secret_key,  # Store actual secret (needed for scans)
                'region': region,
                'is_valid': True
            }
        )
        
        logger.info(f"[CLOUD CONNECT] Stored credentials for project {project_id}")
        logger.info(f"[CLOUD CONNECT] Access key: {access_key[:8]}...{access_key[-4:]}")
        logger.info(f"[CLOUD CONNECT] Secret key length: {len(secret_key)} chars")
        
        return Response({
            'success': True,
            'message': validation_result['message'],
            'data': {
                'is_connected': True,
                'provider': 'aws',
                'region': region,
                'account_id': validation_result.get('account_id')
            }
        }, status=status.HTTP_200_OK)


class CloudStatusView(APIView):
    """
    GET /api/cloud/status/{project_id}/
    
    Get cloud connection status for a project.
    
    Response (200):
        {
            "success": true,
            "data": {
                "is_connected": true,
                "provider": "aws",
                "region": "us-east-1"
            }
        }
    
    Response (200) - Not connected:
        {
            "success": true,
            "data": {
                "is_connected": false,
                "provider": null,
                "region": null,
                "message": "No active cloud connection"
            }
        }
    """
    
    def get(self, request, project_id):
        # Check project exists
        try:
            project = Project.objects.get(id=project_id)
        except Project.DoesNotExist:
            return Response({
                'success': False,
                'error': 'Project not found'
            }, status=status.HTTP_404_NOT_FOUND)
        
        # Get connection
        try:
            connection = CloudConnection.objects.get(project=project, is_valid=True)
            return Response({
                'success': True,
                'data': {
                    'is_connected': True,
                    'provider': connection.provider,
                    'region': connection.region,
                    'message': 'Cloud credentials validated'
                }
            }, status=status.HTTP_200_OK)
        except CloudConnection.DoesNotExist:
            return Response({
                'success': True,
                'data': {
                    'is_connected': False,
                    'provider': None,
                    'region': None,
                    'message': 'No active cloud connection'
                }
            }, status=status.HTTP_200_OK)

