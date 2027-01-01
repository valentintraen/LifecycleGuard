from django.apps import AppConfig


class LifecycleConfig(AppConfig):
    name = "lifecycle"

    def ready(self):
        from catalog.loader import CHOSEN_PRODUCTS
        from jobs.models import Job
        from jobs.schedules import TASKS, Task
        from jobs.services import HANDLERS, OFTEN

        from .automatic import update
        from .feed import HOST
        from .importer import run
        from .services import chosen_products

        HANDLERS[Job.Type.EOL_IMPORT] = run
        OFTEN.append(update)
        CHOSEN_PRODUCTS.append(chosen_products)
        TASKS[Job.Type.EOL_IMPORT] = Task(HOST, minimum=6, default=24)
