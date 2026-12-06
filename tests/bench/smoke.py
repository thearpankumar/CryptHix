"""Brings the stack up in the guest, runs `status`, and takes it down: the check that the
virtual machine runner works."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmstack  # noqa: E402

stack = vmstack.Stack(os.environ["CRYPTHIX_BIN"], vmstack.work_dir("cx-smoke"))
stack.prepare()
vmstack.say("init: " + repr(stack.init_vault())[:600])
stack.start()
vmstack.say("status: " + stack.cli(vmstack.HUMAN, "status").stdout)
stack.unlock_and_mount()
vmstack.say("mounted: " + repr(os.listdir(stack.mount)) if os.access(stack.mount, os.R_OK) else "mounted")
stack.stop()
vmstack.say("smoke ok")
