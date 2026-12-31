"""``sre-kit practice``: try the kit on other platforms, and keep score honestly.

* :mod:`.targets`: every platform, in build order, with pinned versions and sources;
* :mod:`.check`: the read-only check that runs first (memory, disk, access, software);
* :mod:`.engine`: one practice run, optionally blind, recorded pass or miss;
* :mod:`.drivers`: how each target is set up, broken and cleaned up;
* :mod:`.hostcheck`: the read-only host check for single Linux machines;
* :mod:`.aiopslab`: the connector that hands the kit's answer to AIOpsLab.

Every external program runs through an injected runner, so tests never start one.
"""
