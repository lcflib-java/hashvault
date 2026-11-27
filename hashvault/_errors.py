"""统一异常体系。"""


class HashVaultError(Exception):
    """本库所有异常的基类。"""


class IntegrityError(HashVaultError):
    """链完整性被破坏（篡改/断链/乱序）。"""


class AnchorError(HashVaultError):
    """锚点不存在或与当前链头不匹配（完备性/独立性校验失败）。"""


class UnsupportedAlgorithm(HashVaultError):
    """请求了不支持或未安装的摘要算法。"""
