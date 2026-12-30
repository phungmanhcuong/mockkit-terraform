"""The mock itself: moto, corrected by the rules of this package. python -m mockkit_terraform.server -p 5000"""

import os
import pkgutil
from importlib import import_module

os.environ.setdefault("MOTO_ACCOUNT_ID", "111122223333")


def main() -> None:
    import moto.server
    from moto.core.config import default_user_config

    from . import rules
    from .layer import Layer
    from .rights import Runner

    for module in sorted(m.name for m in pkgutil.iter_modules(rules.__path__)):
        import_module(f"{rules.__name__}.{module}")
    default_user_config.setdefault("iam", {})["load_aws_managed_policies"] = True  # like AWSLambdaBasicExecutionRole
    default_user_config.setdefault("stepfunctions", {})["execute_state_machine"] = True  # workflows really run
    dispatcher, runner = moto.server.DomainDispatcherApplication, Runner.from_environment()
    moto.server.DomainDispatcherApplication = lambda *a: Layer(dispatcher(*a), runner)
    moto.server.main()


if __name__ == "__main__":
    main()
