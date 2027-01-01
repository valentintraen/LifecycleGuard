"""`account_event` is sent for every change to an account; the audit log listens to it.

Arguments: action, user, author (None for the command line or an anonymous visitor), details.
Never put a password in the details.
"""

from django.dispatch import Signal

account_event = Signal()
