"""Policy loader that substitutes a default instance on failure."""


class PolicyConfig:
    pass


def load_policy_config(path):
    try:
        return PolicyConfig.parse(path)
    except Exception:
        return PolicyConfig()
