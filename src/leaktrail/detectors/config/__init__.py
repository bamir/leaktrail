"""Find risky settings in files that describe how a project is built and run.

Nothing here follows values. Each check looks for a setting that is risky
whatever the rest of the project does, and is less certain where that depends
on how the file is used.
"""

import re

from leaktrail.detectors.code.language import Check, Language
from leaktrail.detectors.config import actions, containers, docker, terraform, web


def _settings(name: str, pattern: str, check: Check) -> Language:
    return Language(name, (), "config.toml", check, pattern=re.compile(f"(?i){pattern}"))


# The first one that matches is used, so the kinds of YAML file with a name of
# their own come before the others.
SETTINGS = (
    _settings("GitHub Actions", r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$|(?:^|/)action\.ya?ml$",
             actions.find),
    _settings("Docker Compose", r"(?:^|/)(?:docker-)?compose[^/]*\.ya?ml$",
             containers.find_compose),
    _settings("Kubernetes", r"\.ya?ml$", containers.find_kubernetes),
    _settings("Dockerfile", r"(?:^|/)(?:docker|container)file(?:\.[^/]+)?$|\.dockerfile$",
             docker.find),
    _settings("Terraform", r"\.tf$", terraform.find),
    _settings("Shell", r"\.(?:sh|bash)$", docker.find_in_script),
    _settings("HTML", r"\.html?$", web.find_in_page),
    _settings("Settings", r"(?:^|/)\.env(?:\.[^/]+)?$", web.find_in_environment),
    _settings("Web server", r"(?:^|/)(?:\.htaccess|\.user\.ini|php\.ini|web\.config)$|\.conf$",
             web.find_in_server),
)
