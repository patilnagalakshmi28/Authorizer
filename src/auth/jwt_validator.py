import jwt
from jwt import PyJWKClient
from src.exceptions.auth_exceptions import InvalidTokenException, TokenExpiredException
from src.config.logger_config import get_logger

logger = get_logger()

def get_signing_key(token, jwks_url):
    """
    Fetch the signing key from JWKS endpoint

    Args:
        token: JWT token
        jwks_url: URL of the JWKS endpoint

    Returns:
        PyJWK: The signing key

    Raises:
        InvalidTokenException: If signing key cannot be retrieved
    """
    try:
        jwks_client = PyJWKClient(jwks_url)
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        return signing_key
    except Exception as e:
        logger.error(f"Failed to get signing key: {str(e)}")
        raise InvalidTokenException(f"Failed to get signing key: {str(e)}")

def validate_token(token, signing_key, issuer, audience, provider):
    """
    Validate JWT token

    Args:
        token: JWT token
        signing_key: Key used to verify the token signature
        issuer: Expected issuer
        audience: Expected audience
        provider: Identity provider (ping or cognito)

    Returns:
        dict: Decoded token claims

    Raises:
        TokenExpiredException: If token has expired
        InvalidTokenException: If token is invalid
    """
    try:
        if provider == "ping":
            return jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256","RS512"],
                issuer=issuer,
                options={"verify_exp": True,"verify_aud": False}
            )
        elif provider == "cognito":
            decoded = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=issuer,
                options={"verify_exp": True, "verify_aud": False}
            )
            if decoded.get('client_id') != audience:
                logger.warning(f"Invalid client_id claim. Expected: {audience}, Got: {decoded.get('client_id')}")
                raise InvalidTokenException("Invalid client_id claim")
            return decoded
        else:
            raise InvalidTokenException(f"Unsupported provider: {provider}")

    except jwt.ExpiredSignatureError as e:
        logger.warning(f"Token expired: {str(e)}")
        raise TokenExpiredException("Token has expired")
    except jwt.InvalidTokenError as e:
        logger.warning(f"Invalid token: {str(e)}")
        raise InvalidTokenException(f"Invalid token: {str(e)}")

def get_http_method(event):
    """
    Extract HTTP method from API Gateway event

    Args:
        event: API Gateway event

    Returns:
        str: HTTP method (GET, POST, etc.)
    """
    method_arn = event['methodArn']
    api_gateway_arn_parts = method_arn.split(':')[5].split('/')
    http_method = api_gateway_arn_parts[2].upper()
    return http_method


def is_scope_authorized(token_scopes, http_method, scope_methods_mapping):
    """
    Validate if token scopes authorize the requested HTTP method

    Args:
        token_scopes: Scopes from the token
        http_method: HTTP method being requested
        scope_methods_mapping: Mapping of scopes to allowed HTTP methods

    Returns:
        bool: True if authorized

    Raises:
        InsufficientScopeException: If token lacks required scopes
    """
    from src.exceptions.auth_exceptions import InsufficientScopeException

    if isinstance(token_scopes, str):
        token_scopes = token_scopes.split()

    if not any(scope in scope_methods_mapping for scope in token_scopes):
        logger.warning(f"Token missing required scopes. Token scopes: {token_scopes}")
        raise InsufficientScopeException("Token missing required scopes")

    for scope in token_scopes:
        if scope in scope_methods_mapping and http_method in scope_methods_mapping[scope]:
            return True

    logger.warning(f"No matching scope grants {http_method} permission. Token scopes: {token_scopes}")
    raise InsufficientScopeException(f"No matching scope grants {http_method} permission")
