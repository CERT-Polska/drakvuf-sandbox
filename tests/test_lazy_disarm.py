import pathlib

import pytest
from pydantic import ValidationError

from drakrun.analyzer.analysis_options import AnalysisOptions
from drakrun.analyzer.analyzer import prepare_drakvuf_args
from drakrun.lib.config import (
    DrakrunConfig,
    DrakrunConfigSection,
    DrakrunDefaultsPresetSection,
    NetworkConfigSection,
    RedisConfigSection,
)


def _config(presets=None, **drakrun):
    return DrakrunConfig.model_construct(
        redis=RedisConfigSection(),
        network=NetworkConfigSection(
            dns_server="use-gateway-address", out_interface="default", net_enable=False
        ),
        drakrun=DrakrunConfigSection(
            plugins=["procmon"], default_timeout=60, **drakrun
        ),
        preset={
            name: DrakrunDefaultsPresetSection(**values)
            for name, values in (presets or {}).items()
        },
    )


def _drakvuf_args(config, **options):
    options = AnalysisOptions.with_config_defaults(config, **options)
    return prepare_drakvuf_args(pathlib.Path("/tmp/analysis"), options)


def _lazy_disarm_arg(args):
    if "--lazy-disarm" not in args:
        return None
    return args[args.index("--lazy-disarm") + 1]


def test_lazy_disarm_is_on_by_default():
    assert _lazy_disarm_arg(_drakvuf_args(_config())) == "4"


def test_lazy_disarm_from_config():
    assert _lazy_disarm_arg(_drakvuf_args(_config(lazy_disarm=8))) == "8"


def test_lazy_disarm_turned_off():
    assert _lazy_disarm_arg(_drakvuf_args(_config(lazy_disarm=0))) is None


def test_lazy_disarm_from_preset():
    config = _config(presets={"off": {"lazy_disarm": 0}, "other": {}}, lazy_disarm=8)
    assert _lazy_disarm_arg(_drakvuf_args(config, preset="off")) is None
    assert _lazy_disarm_arg(_drakvuf_args(config, preset="other")) == "8"


def test_extra_drakvuf_args_override_lazy_disarm():
    config = _config(extra_drakvuf_args={"--lazy-disarm": 2})
    assert _lazy_disarm_arg(_drakvuf_args(config)) == "2"


def test_lazy_disarm_must_not_be_negative():
    with pytest.raises(ValidationError):
        _config(lazy_disarm=-1)
