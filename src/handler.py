import json
import jwt
from src.config.logger_config import get_logger
from src.exceptions.auth_exceptions import (
    TokenExpiredException, InvalidTokenException, ConfigurationException, AuthException
)
from src.auth.token_extractor import extract_token
from src.auth.token_extractor import get_issuer_info
from src.auth.jwt_validator import get_signing_key, validate_token, get_http_method, is_scope_authorized
from src.config.environment_variables import validate_config, get_scope_methods_mapping
from src.auth.policy_generator import generate_policy, deny_with_message


logger = get_logger(__name__)

def handler(event, context):
    """
    Main authorization handler

    Args:
        event: API Gateway event
        context: Lambda context

    Returns:
        dict: IAM policy document

    Raises:
        Exception: If authorization fails
    """
    try:
        validate_config()
        logger.info(f"Event received: {json.dumps(event)}")

        token = extract_token(event)
        logger.info(f"Token extracted: {token[:10]}...")

        # Get issuer information
        issuer_info = get_issuer_info(token)
        logger.info(f"Issuer: {issuer_info['issuer']}")

        # Get signing key
        signing_key = get_signing_key(token, issuer_info['jwks_url'])
        logger.info("Obtained signing key from JWKS")

        # Validate token
        decoded = validate_token(
            token,
            signing_key,
            issuer_info['issuer'],
            issuer_info['audience'],
            issuer_info['provider']
        )
        logger.info(f"{issuer_info['provider'].capitalize()} token successfully validated")

        # Get HTTP method
        http_method = get_http_method(event)
        logger.info(f"HTTP Method: {http_method}")

        scope_methods_mapping = get_scope_methods_mapping()
        logger.info(f"Scope methods mapping: {scope_methods_mapping}")

        # Get token scopes
        token_scopes = decoded.get('scope', [])
        logger.info(f"Token scopes: {token_scopes}")

        # Validate scopes
        is_scope_authorized(token_scopes, http_method, scope_methods_mapping)

        # Generate policy
        principal_id = decoded.get('sub', 'user')
        context = {
            'email': decoded.get('email', ''),
            'scope': ' '.join(token_scopes) if isinstance(token_scopes, list) else token_scopes,
            'custom_claims': json.dumps(decoded)
        }

        policy = generate_policy(principal_id, 'Allow', event['methodArn'], context)

        logger.info("Allow policy generated successfully")
        return policy

    except TokenExpiredException as e:
        logger.warning("Token expired")
        return deny_with_message(str(e))
    except InvalidTokenException as e:
        logger.warning(f"Invalid token: {str(e)}")
        return deny_with_message(str(e))
    except ConfigurationException as e:
        logger.error(f"Configuration error: {str(e)}")
        return deny_with_message(str(e))
    except AuthException as e:
        logger.warning(f"Authorization failed: {str(e)}")
        return deny_with_message(str(e))
    except Exception as e:
        logger.error(f"Unexpected error during authorization: {str(e)}")
        return deny_with_message(str(e))