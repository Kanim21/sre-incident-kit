"""The sre-kit agent for AIOpsLab. Run it with AIOpsLab's own Python, from its checkout.

    KUBECONFIG=<the kit's file> SRE_KIT_BIN=<path to sre-kit> SRE_KIT_CONFIG=<config> \
        poetry run python <this file> <problem id> [<problem id> ...]

``sre-kit practice run aiopslab`` sets all of this. The agent never runs commands in the
cluster: it asks the kit for its answer (``sre-kit practice answer``, read-only) and
replies with one fenced submit(...) call. AIOpsLab's own grading is used unchanged and
printed as one JSON line per problem.
"""

import asyncio
import json
import os
import subprocess
import sys


def task_type(pid):
    for t in ("detection", "localization"):
        if f"-{t}-" in pid or pid.endswith(f"-{t}"):
            return t
    return None


def kit_answer():
    out = subprocess.run([os.environ["SRE_KIT_BIN"], "practice", "answer", "--config", os.environ["SRE_KIT_CONFIG"]],
                         capture_output=True, text=True, check=True, timeout=120)
    return json.loads(out.stdout)


class SreKitAgent:
    def __init__(self, task):
        self.task = task
        self.reply = None

    def init_context(self, problem_desc, instructions, apis):
        pass  # the kit reads its own signals; the problem text is not used as instructions

    async def get_action(self, state):
        ans = kit_answer()
        if self.task == "detection":
            call = "submit(" + json.dumps("Yes" if ans["firing"] else "No") + ")"
        else:
            call = "submit(" + json.dumps(list(ans["services"][:3])) + ")"
        self.reply = "```\n" + call + "\n```"
        return self.reply


def main(pids):
    from aiopslab.orchestrator import Orchestrator  # AIOpsLab's own package

    for pid in pids:
        task = task_type(pid)
        if task is None:
            print(json.dumps({"pid": pid, "skipped": "unsupported task type"}), flush=True)
            continue
        agent = SreKitAgent(task)
        orch = Orchestrator()
        orch.register_agent(agent, name="sre-kit")
        desc, instructions, apis = orch.init_problem(pid)
        agent.init_context(desc, instructions, apis)
        results = asyncio.run(orch.start_problem(max_steps=1))
        print(json.dumps({"pid": pid, "task": task, "reply": agent.reply, "results": results}, default=str), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
