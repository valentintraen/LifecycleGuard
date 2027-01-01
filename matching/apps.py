from django.apps import AppConfig


class MatchingConfig(AppConfig):
    name = "matching"

    def ready(self):
        from jobs.models import Job
        from jobs.services import AT_START, HANDLERS, OFTEN
        from nvd.services import SAVED

        from .compare import request, run, try_again
        from .index import add

        HANDLERS[Job.Type.NVD_COMPARE] = run
        OFTEN.append(request)
        AT_START.append(try_again)
        SAVED.append(add)
