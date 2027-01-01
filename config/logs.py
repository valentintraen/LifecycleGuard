import logging


class OneLineForARefusal(logging.Filter):
    """A person without the role gets a 403: it is not an error, and its trace would hide them."""

    def filter(self, record):
        if getattr(record, "status_code", None) == 403:
            record.exc_info = record.exc_text = None
        return True
