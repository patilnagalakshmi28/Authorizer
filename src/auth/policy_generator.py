def generate_policy(principal_id, effect, resource, context=None):
    """
    Generate IAM policy for API Gateway

    Args:
        principal_id: Principal ID (usually from token subject)
        effect: 'Allow' or 'Deny'
        resource: Resource ARN
        context: Optional context to include in the response

    Returns:
        dict: Policy document
    """
    auth_response = {
        'principalId': principal_id,
        'policyDocument': {
            'Version': '2012-10-17',
            'Statement': [
                {
                    'Action': 'execute-api:Invoke',
                    'Effect': effect,
                    'Resource': resource
                }
            ]
        }
    }

    if context:
        auth_response['context'] = context

    return auth_response

def deny_with_message(msg):
    """
    Generate a Deny IAM policy with a custom error message for API Gateway

    Args:
        msg (str): Custom error message to include in the policy context

    Returns:
        dict: IAM policy document with 'Deny' effect and context containing the error message
    """
    policy = generate_policy("user", "Deny", "*")
    policy["context"] = {"errorMessage": msg}
    return policy
