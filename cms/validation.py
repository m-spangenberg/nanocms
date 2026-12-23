from cerberus import Validator

stream_schema = {
    "access_token_required": {"type": "boolean", "required": False},
    "items": {"type": "list", "schema": {"type": "dict"}},
}


def validate_stream_json(data):
    """
    Validate stream JSON: either a list of objects (the usual shape) or
    a dict with optional access_token_required / items fields.

    :param data: The JSON data to validate
    :return: True if valid, False otherwise
    """
    if isinstance(data, list):
        return all(isinstance(item, dict) for item in data)
    if isinstance(data, dict):
        return Validator(stream_schema, allow_unknown=True).validate(data)
    return False
