//! Conservative register dataflow for a single candidate entry. Calls are barriers.
//! Evidence is about this subgraph only. It never certifies a high-level signature.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
pub struct Node {
    pub step: Step,
    pub slot: Option<Step>,
    pub next: u32,
}
pub struct Layout {
    pub code: BTreeMap<u32, Node>,
    pub gaps: BTreeMap<u32, String>,
    pub entry: u32,
    pub arch: Target,
    pub indirect: BTreeSet<u32>,
    pub stops: BTreeSet<u32>,
}
impl Node {
    fn edges(&self) -> Vec<(u32, bool)> {
        match self.step.flow {
            Flow::Branch(_, a) | Flow::Likely(_, a) => vec![(a, true), (self.next, false)],
            Flow::Next | Flow::CondReturn(_) => vec![(self.next, true)],
            Flow::Jump(a) => vec![(a, true)],
            _ => vec![],
        }
    }
}
pub fn analyze(
    arch: Target,
    img: &Image,
    entry: u32,
    limit: usize,
    targets: &[u32],
    stop_at: &[u32],
) -> Res<Layout> {
    if limit == 0 || limit > 65536 {
        return Err("limit must be 1..65536".into());
    }
    let mut work = VecDeque::from([entry]);
    work.extend(targets);
    let stops: BTreeSet<u32> = stop_at.iter().copied().collect();
    if stops.contains(&entry) {
        return Err("entry cannot be a block exit".into());
    }
    let mut code = BTreeMap::new();
    let mut gaps = BTreeMap::new();
    let mut indirect = BTreeSet::new();
    while let Some(pc) = work.pop_front() {
        if stops.contains(&pc) || code.contains_key(&pc) || gaps.contains_key(&pc) {
            continue;
        }
        if code.len() + gaps.len() >= limit {
            gaps.insert(pc, "instruction limit".to_string());
            break;
        }
        let decoded = (|| -> Res<Node> {
            let step = arch.lift(img, pc)?;
            let mut next = pc.checked_add(step.len).ok_or("address wrap")?;
            let slot = if arch == Target::Ps2 && !matches!(step.flow, Flow::Next) {
                let slot = arch
                    .lift(img, next)
                    .map_err(|s| format!("delay slot: {s}"))?;
                if !matches!(slot.flow, Flow::Next) {
                    return Err("control flow in delay slot".into());
                }
                next = next.checked_add(4).ok_or("slot wrap")?;
                Some(slot)
            } else {
                None
            };
            Ok(Node { step, slot, next })
        })();
        match decoded {
            Err(e) => {
                gaps.insert(pc, e);
            }
            Ok(n) => {
                for (a, _) in n.edges() {
                    work.push_back(a)
                }
                match n.step.flow {
                    Flow::Call(a) => {
                        work.push_back(n.next);
                        work.push_back(a)
                    }
                    Flow::IndirectCall(_) => {
                        work.push_back(n.next);
                        indirect.insert(pc);
                    }
                    Flow::Indirect(_) => {
                        indirect.insert(pc);
                    }
                    _ => (),
                }
                code.insert(pc, n);
            }
        }
    }
    Ok(Layout {
        code,
        gaps,
        entry,
        arch,
        indirect,
        stops,
    })
}
fn regs(bits: u32) -> Vec<u32> {
    (0..32).filter(|i| bits & mask(*i) != 0).collect()
}
impl Layout {
    pub fn report(&self, img: &Image) -> Value {
        let (args, results, abi) = match self.arch {
            Target::Power => (0x7f8, 0x18, "PowerPC EABI r3-r10"),
            Target::Ps2 => (0xff0, 0xc, "EE r4-r11"),
            Target::Xbox => (6, 5, "x86 ECX/EDX candidates plus stack"),
        };
        let mut incoming = BTreeMap::from([(self.entry, 0u32)]);
        let mut pending = VecDeque::from([self.entry]);
        let (mut inputs, mut outputs, mut rets, mut barrier) =
            (0u32, !0u32, BTreeSet::new(), false);
        while let Some(pc) = pending.pop_front() {
            let Some(n) = self.code.get(&pc) else {
                barrier = true;
                continue;
            };
            let mut writes = incoming[&pc];
            inputs |= n.step.reads & !writes;
            writes |= n.step.writes;
            let mut with_slot = writes;
            if let Some(s) = &n.slot {
                inputs |= s.reads & !writes;
                with_slot |= s.writes;
            }
            match n.step.flow {
                Flow::Return | Flow::CondReturn(_) => {
                    rets.insert(pc);
                    outputs &= with_slot;
                }
                Flow::Indirect(_) | Flow::IndirectCall(_) | Flow::Call(_) => barrier = true,
                _ => (),
            }
            for (to, taken) in n.edges() {
                let new = if !taken && matches!(n.step.flow, Flow::Likely(..)) {
                    writes
                } else {
                    with_slot
                };
                let out = incoming.get(&to).map_or(new, |prev| prev & new);
                if incoming.insert(to, out) != Some(out) {
                    pending.push_back(to)
                }
            }
        }
        let closed = !barrier && !rets.is_empty();
        let slots = self.code.values().filter(|x| x.slot.is_some()).count();
        json!({"entry":self.entry,"symbol":img.symbols.get(&self.entry),"architecture":format!("{:?}",self.arch),
   "instruction_nodes":self.code.len(),"delay_slots":slots,"gaps":self.gaps,"indirect_sites":self.indirect,"block_exits":self.stops,
   "coverage":if self.gaps.is_empty()&&self.indirect.is_empty(){"static"}else{"partial"},
   "abi":{"profile":abi,"live_in_gprs":regs(inputs),"possible_integer_arguments":regs(inputs&args),
   "return_sites":rets,"closed_leaf":closed,
   "result_registers_written_on_all_returns":if closed{regs(outputs&results)}else{vec![]},
   "x86_stack":super::objects::stack_evidence(self,img), "signature_proven":false},
   "object_evidence":super::objects::recover(self,img)})
    }
}
