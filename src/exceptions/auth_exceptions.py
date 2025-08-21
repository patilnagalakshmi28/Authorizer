class AuthException(Exception):
    """Base exception for all authentication errors"""
    pass

class MissingTokenException(AuthException):
    """Raised when authorization token is missing"""
    pass

class InvalidTokenException(AuthException):
    """Raised when token is invalid"""
    pass

class TokenExpiredException(AuthException):
    """Raised when token has expired"""
    pass

class UnknownIssuerException(AuthException):
    """Raised when token issuer is unknown"""
    pass

class IssuerNotFoundException(AuthException):
    """Raised when issuer claim is not found in token"""
    pass

class InsufficientScopeException(AuthException):
    """Raised when token lacks required scopes"""
    pass

class ConfigurationException(Exception):
    """Raised when there's a configuration error"""
    pass
