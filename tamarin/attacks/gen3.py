import sys
# variants: A = v0.2 spec (caps not bound to sigma_T, ISL secure)
#           B = v0.3 (Tok/caps bound in sigma_T, ISL secure)
#           C = v0.3 with a fully attacker-controlled ISL (read + write)
V = sys.argv[1]
CAPS_BOUND = V in ("B", "C"); ISL_PUBLIC = V == "C"
def sigmsg(ep, ct): return f"<'prepos', sid, '{ep}', Sn, {ct}, T, h(caps)>"
def prepos(ep0, ep1): return f"""
rule T_Prepos_{ep0}{ep1}:
  [ TState(T, sid, S, K, '{ep0}', caps), !NodePk(Sn, pkN), Fr(~ss), !TLtk(T, ltk) ]
  --[ Prepos(T, sid, Sn) ]->
  [ TWait(T, sid, S, K, Sn, ~ss, '{ep1}', caps),
    Out(senc(<'prepos', sid, '{ep1}', Sn, aenc(~ss, pkN), sign({sigmsg(ep1, 'aenc(~ss, pkN)')}, ltk)>, K)) ]
"""
def handoff(ep0, ep1):
    out = f", Out(<S, Sn, T, sid, '{ep1}', ct, h(<'chain', K>), sg, h(caps), caps>)" if ISL_PUBLIC else ""
    return f"""
rule N_Handoff_{ep0}{ep1}:
  [ NState(S, T, sid, K, '{ep0}', caps), In(senc(<'prepos', sid, '{ep1}', Sn, ct, sg>, K)) ]
  --[ Handoff(S, Sn, T, sid) ]->
  [ ISL(S, Sn, <T, sid, '{ep1}', ct, h(<'chain', K>), sg, h(caps), caps>){out} ]
"""
def accept(ep):
    htok = "h(caps)" if CAPS_BOUND else "htok"   # v0.2: sig covers H(Tok), but caps travel unbound beside it
    ho = f"<T, sid, '{ep}', aenc(ss, pk(dk)), c, sg, {htok}, caps>"
    return f"""
rule N_Accept_{ep}:
  [ ISL(S, Sn, {ho}), !Node(Sn, dk), !TPk(T, pkT) ]
  --[ Eq(verify(sg, <'prepos', sid, '{ep}', Sn, aenc(ss, pk(dk)), T, {htok}>, pkT), true) ]->
  [ NPending(Sn, T, sid, h(<ss, c, Sn, '{ep}'>), '{ep}', caps) ]
"""
inject = ("""
rule ISL_Inject:   /* ISL has no protection at all: attacker writes any HANDOFF from any S */
  [ In(<S, Sn, T, sid, ep, ct, c, sg, ht, caps>) ] --[ IslInject(S, Sn) ]-> [ ISL(S, Sn, <T, sid, ep, ct, c, sg, ht, caps>) ]
""" if ISL_PUBLIC else """
rule Corrupt_Handoff:
  [ !Compromised(S), In(<Sn, T, sid, ep, ct, c, sg, ht, caps>) ]
  --[ FakeHandoff(S, Sn) ]->
  [ ISL(S, Sn, <T, sid, ep, ct, c, sg, ht, caps>) ]
""")
body = f"""theory OrbitHandover_{ {'A':'v02','B':'v03','C':'v03_publicISL'}[V] }
/* Variant {V}. Bounded to epochs 0->1->2. Adds: capabilities in HANDOFF, explicit node->terminal
   confirmation, {'attacker-controlled ISL' if ISL_PUBLIC else 'secure ISL'}. */
begin
builtins: asymmetric-encryption, symmetric-encryption, hashing, signing

restriction OneKeyPerNode: "All S #i #j. NodeSetup(S)@i & NodeSetup(S)@j ==> #i = #j"
restriction OneKeyPerTerminal: "All T #i #j. TermSetup(T)@i & TermSetup(T)@j ==> #i = #j"
restriction Equality: "All x y #i. Eq(x, y)@i ==> x = y"

rule Terminal_Setup:
  [ Fr(~ltk) ] --[ TermSetup($T) ]-> [ !TLtk($T, ~ltk), !TPk($T, pk(~ltk)), Out(pk(~ltk)) ]
rule Node_Setup:
  [ Fr(~dk) ] --[ NodeSetup($S) ]-> [ !Node($S, ~dk), !NodePk($S, pk(~dk)), Out(pk(~dk)) ]

/* Phase 1 + 3 abstracted: T and S0 share K0; the client-authorised capability set is $caps */
rule Session_Start:
  [ Fr(~sid), Fr(~K), !Node(S0, dk0), !TLtk(T, ltk) ]
  --[ TermKey(T, ~sid, S0, ~K), NodeAccepts(S0, T, ~sid, ~K), TermCaps(T, ~sid, $caps),
      NodeCaps(S0, T, ~sid, $caps) ]->
  [ TState(T, ~sid, S0, ~K, '0', $caps), NState(S0, T, ~sid, ~K, '0', $caps), Out(~sid) ]
{prepos('0','1')}{prepos('1','2')}{handoff('0','1')}{handoff('1','2')}
rule Corrupt_Node:
  [ !Node(S, dk) ] --[ Corrupt(S) ]-> [ !Compromised(S), Out(dk) ]
rule Leak_Session:
  [ !Compromised(S), NState(S, T, sid, K, ep, caps) ] --[ Leak(S, sid) ]-> [ Out(<T, sid, K>) ]
{inject}{accept('1')}{accept('2')}
rule T_Confirm:
  let Kn = h(<ss, h(<'chain', K>), Sn, ep>) in
  [ TWait(T, sid, S, K, Sn, ss, ep, caps) ]
  --[ TermKey(T, sid, Sn, Kn) ]->
  [ TState(T, sid, Sn, Kn, ep, caps), TAwait(T, sid, Sn, Kn), Out(<'confirm', sid, h(<'cT', sid, Kn>)>) ]

rule N_Confirm:
  [ NPending(Sn, T, sid, Kn, ep, caps), In(<'confirm', sid, h(<'cT', sid, Kn>)>) ]
  --[ NodeAccepts(Sn, T, sid, Kn), NodeCaps(Sn, T, sid, caps) ]->
  [ NState(Sn, T, sid, Kn, ep, caps), Out(h(<'cS', sid, Kn>)) ]

rule T_Final:
  [ TAwait(T, sid, Sn, Kn), In(h(<'cS', sid, Kn>)) ] --[ TermAccepts(T, sid, Sn, Kn) ]-> [ ]

lemma executable:
  exists-trace "Ex S Sn T sid K #i #j #k. Handoff(S, Sn, T, sid)@i & NodeAccepts(Sn, T, sid, K)@j
     & TermAccepts(T, sid, Sn, K)@k & not (Ex X #c. Corrupt(X)@c)"

lemma epoch_key_secrecy:
  "All T sid Sn K #i #j. TermKey(T, sid, Sn, K)@i & K(K)@j ==> Ex #r. Corrupt(Sn)@r"

lemma terminal_auth_at_new_node:
  "All Sn T sid K #i. NodeAccepts(Sn, T, sid, K)@i
     ==> (Ex #j. TermKey(T, sid, Sn, K)@j) | (Ex #r. Corrupt(Sn)@r)"

lemma node_auth_at_terminal:
  "All T sid Sn K #i. TermAccepts(T, sid, Sn, K)@i
     ==> (Ex #j. NodeAccepts(Sn, T, sid, K)@j & #j < #i) | (Ex #r. Corrupt(Sn)@r)"

lemma capability_integrity:
  "All Sn T sid c #i. NodeCaps(Sn, T, sid, c)@i
     ==> (Ex #j. TermCaps(T, sid, c)@j) | (Ex #r. Corrupt(Sn)@r)"

end
"""
open(f"orbit_handover_{ {'A':'v02','B':'v03','C':'v03_publicISL'}[V] }.spthy", "w").write(body)
