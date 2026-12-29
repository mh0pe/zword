//! Conservative register dataflow for a single candidate entry. Calls are barriers.
//! Evidence is about this subgraph only. It never certifies a high-level signature.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
pub struct Node {
    pub step: Step,
    pub slot: Option<Step>,
    pub next: u32,
    pub taken: Option<bool>,
}
pub struct Layout {
    pub code: BTreeMap<u32, Node>,
    pub gaps: BTreeMap<u32, String>,
    pub entry: u32,
    pub arch: Target,
    pub indirect: BTreeSet<u32>,
    pub fixed: BTreeMap<u32, u32>,
    pub candidates: BTreeMap<u32, Vec<u32>>,
    pub services: BTreeMap<u32, String>,
    pub observations: Bindings,
    pub guarded_imports: BTreeMap<u32, (u32, u32, u32, String)>,
    pub known_branches: BTreeMap<u32, bool>,
    pub callbacks: BTreeMap<u32, (u32, u32, i32)>,
    pub stops: BTreeSet<u32>,
}
impl Node {
    fn edges(&self) -> Vec<(u32, bool)> {
        match self.step.flow {
            Flow::Branch(_, a) | Flow::Likely(_, a) if self.taken == Some(true) => vec![(a, true)],
            Flow::Branch(..) | Flow::Likely(..) if self.taken == Some(false) => {
                vec![(self.next, false)]
            }
            Flow::CondReturn(_) if self.taken == Some(true) => vec![],
            Flow::Branch(_, a) | Flow::Likely(_, a) => vec![(a, true), (self.next, false)],
            Flow::Service(_) | Flow::Next | Flow::CondReturn(_) => vec![(self.next, true)],
            Flow::Jump(a) => vec![(a, true)],
            _ => vec![],
        }
    }
}
impl Node {
    pub(super) fn successors(&self) -> Vec<u32> {
        match self.step.flow {
            Flow::Call(a) => vec![self.next, a],
            Flow::IndirectCall(_) => vec![self.next],
            _ => self.edges().into_iter().map(|(a, _)| a).collect(),
        }
    }
}
pub fn analyze(
    arch: Target,
    img: &Image,
    tables: &Image,
    roots: &[u32],
    limit: usize,
    stop_at: &[u32],
    observed: &Bindings,
) -> Res<Layout> {
    let entry = *roots.first().ok_or("no entries")?;
    let mut work = VecDeque::from(roots.to_vec());
    let stops: BTreeSet<u32> = stop_at.iter().copied().collect();
    if roots.iter().any(|p| stops.contains(p)) {
        return Err("entry cannot be a block exit".into());
    }
    let mut code = BTreeMap::new();
    let mut gaps = BTreeMap::new();
    let mut sites = BTreeSet::new();
    let mut services = BTreeMap::new();
    let mut candidates = BTreeMap::new();
    let mut fixed = BTreeMap::new();
    let mut callbacks = BTreeMap::new();
    // Only an uninterrupted fallthrough chain can prove a register value.
    // Once a target is discovered keep it as a barrier, even if a later
    // predecessor invalidates the original value that led us there.
    let mut barriers: BTreeSet<_> = roots.iter().copied().collect();
    let mut prev = BTreeMap::new();
    let mut limited = false;
    loop {
        while let Some(pc) = work.pop_front() {
            if stops.contains(&pc) || code.contains_key(&pc) || gaps.contains_key(&pc) {
                continue;
            }
            if code.len() + gaps.len() >= limit {
                gaps.insert(pc, "instruction limit".to_string());
                limited = true;
                break;
            }
            let decoded = (|| -> Res<Node> {
                let step = arch.lift(img, pc)?;
                let mut next = pc.checked_add(step.len).ok_or("address wrap")?;
                let slot = if arch == Target::Ps2
                    && !matches!(step.flow, Flow::Next | Flow::Service(_) | Flow::Trap)
                {
                    let slot = arch
                        .lift(img, next)
                        .map_err(|s| format!("delay slot: {s}"))?;
                    if !matches!(slot.flow, Flow::Next | Flow::Trap | Flow::Service(_)) {
                        return Err("control flow in delay slot".into());
                    }
                    next = next.checked_add(4).ok_or("slot wrap")?;
                    Some(slot)
                } else {
                    None
                };
                Ok(Node {
                    step,
                    slot,
                    next,
                    taken: None,
                })
            })();
            let n = match decoded {
                Ok(n) => n,
                Err(e) => {
                    gaps.insert(pc, e);
                    continue;
                }
            };
            for a in n.successors() {
                work.push_back(a);
                if a != n.next
                    || !matches!(n.step.flow, Flow::Next | Flow::Branch(..))
                    || prev.insert(a, pc).is_some()
                {
                    barriers.insert(a);
                }
            }
            match &n.step.flow {
                Flow::IndirectCall(_) | Flow::Indirect(_) => {
                    sites.insert(pc);
                }
                _ => (),
            }
            code.insert(pc, n);
        }
        let mut changed = false;
        fixed.clear();
        candidates.clear();
        callbacks.clear();
        for &pc in &sites {
            let mut chain = Vec::new();
            let mut pos = pc;
            while !barriers.contains(&pos) && chain.len() < 64 {
                let Some(&p) = prev.get(&pos) else { break };
                if code[&p].slot.is_some() {
                    break;
                }
                chain.push(p);
                pos = p;
            }
            let end = chain
                .iter()
                .position(|a| !matches!(code[a].step.flow, Flow::Next))
                .unwrap_or(chain.len());
            let (exact, mut options) =
                resolve::targets(arch, img, tables, pc, &chain[..end], &chain);
            if let Some(dst) = exact {
                fixed.insert(pc, dst);
                options = vec![dst];
            } else {
                if let Some(edges) = observed.get(&pc) {
                    options.extend_from_slice(edges);
                    options.sort_unstable();
                    options.dedup();
                }
                if !options.is_empty() {
                    candidates.insert(pc, options.clone());
                }
                if arch == Target::Power
                    && let Some(slot) = power::callback_slot(img, pc, &chain)
                {
                    callbacks.insert(pc, slot);
                } else if arch == Target::Ps2
                    && let Some(slot) = ps2::callback_slot(img, pc, &chain[..end])
                {
                    callbacks.insert(pc, slot);
                }
            }
            for dst in options {
                if barriers.insert(dst) {
                    changed = true;
                }
                if !code.contains_key(&dst) && !gaps.contains_key(&dst) && !stops.contains(&dst) {
                    work.push_back(dst);
                }
            }
        }
        if limited || (!changed && work.is_empty()) {
            break;
        }
    }
    let mut known_branches = BTreeMap::new();
    if arch != Target::Xbox {
        for (&pc, n) in &code {
            if !matches!(
                n.step.flow,
                Flow::Branch(..) | Flow::Likely(..) | Flow::CondReturn(_)
            ) {
                continue;
            }
            let mut chain = Vec::new();
            let mut pos = pc;
            while !barriers.contains(&pos) && chain.len() < 48 {
                let Some(&p) = prev.get(&pos) else { break };
                if !matches!(code[&p].step.flow, Flow::Next) {
                    break;
                }
                chain.push(p);
                pos = p;
            }
            if let Some(taken) = resolve::branch(arch, img, pc, &chain) {
                known_branches.insert(pc, taken);
            }
        }
    }
    for (&pc, &taken) in &known_branches {
        code.get_mut(&pc).unwrap().taken = Some(taken);
    }
    // Recompute reachability after pruning. Keep limit failures conservative,
    // even when the unfinished work queue includes a newly dead edge.
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::from(roots.to_vec());
    while let Some(pc) = queue.pop_front() {
        if !reachable.insert(pc) {
            continue;
        }
        if let Some(n) = code.get(&pc) {
            queue.extend(n.successors());
            queue.extend(fixed.get(&pc));
            if let Some(addr) = candidates.get(&pc) {
                queue.extend(addr)
            }
        }
    }
    code.retain(|p, _| reachable.contains(p));
    gaps.retain(|p, e| reachable.contains(p) || e == "instruction limit");
    services.clear();
    for (&pc, n) in &code {
        if let Flow::Service(k) | Flow::TailService(k) = &n.step.flow {
            services.insert(pc, k.clone());
        }
        if let Some(Step {
            flow: Flow::Service(k),
            ..
        }) = &n.slot
            && !(matches!(n.step.flow, Flow::Likely(..)) && n.taken == Some(false))
        {
            services.insert(pc + 4, k.clone());
        }
    }
    sites.retain(|p| reachable.contains(p));
    callbacks.retain(|p, _| reachable.contains(p));
    fixed.retain(|p, _| reachable.contains(p));
    candidates.retain(|p, _| reachable.contains(p));
    known_branches.retain(|p, _| reachable.contains(p));
    let mut guarded_imports = BTreeMap::new();
    if arch == Target::Xbox {
        for &pc in &sites {
            if fixed.contains_key(&pc) {
                continue;
            }
            if let Some((alias, guard)) = resolve::register_import(img, tables, &code, pc) {
                code.get_mut(&pc).unwrap().step.c.push_str(&guard);
                guarded_imports.insert(pc, alias);
            }
        }
    }
    let observations = observed
        .iter()
        .filter(|(a, _)| sites.contains(a) && !fixed.contains_key(a))
        .map(|(&a, v)| (a, v.clone()))
        .collect();
    let indirect = sites
        .into_iter()
        .filter(|p| !fixed.contains_key(p))
        .collect();
    Ok(Layout {
        code,
        gaps,
        entry,
        arch,
        indirect,
        stops,
        fixed,
        candidates,
        services,
        callbacks,
        known_branches,
        guarded_imports,
        observations,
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
                if matches!(s.flow, Flow::Service(_)) {
                    barrier = true;
                }
                inputs |= s.reads & !writes;
                with_slot |= s.writes;
            }
            match n.step.flow {
                Flow::Return | Flow::CondReturn(_) => {
                    rets.insert(pc);
                    outputs &= with_slot;
                }
                Flow::Indirect(_)
                | Flow::IndirectCall(_)
                | Flow::Call(_)
                | Flow::Service(_)
                | Flow::TailService(_) => barrier = true,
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
   "runtime_bindings":self.observations,"guarded_imports":self.guarded_imports,"constant_branches":self.known_branches,"fixed_targets":self.fixed,"guarded_targets":self.candidates,"callback_loads":self.callbacks,"services":self.services,
   "coverage":if self.gaps.is_empty()&&self.indirect.is_empty()&&self.services.is_empty(){"static"}else{"partial"},
   "abi":{"profile":abi,"live_in_gprs":regs(inputs),"possible_integer_arguments":regs(inputs&args),
   "return_sites":rets,"closed_leaf":closed,
   "result_registers_written_on_all_returns":if closed{regs(outputs&results)}else{vec![]},
   "x86_stack":super::objects::stack_evidence(self,img), "signature_proven":false},
   "object_evidence":super::objects::recover(self,img)})
    }
}

impl Layout {
    /// Compute the least fixed point over all known direct and proven edges.
    /// Register/memory hypotheses never remove a dynamic requirement.
    pub fn census(&self, roots: &[u32]) -> Value {
        let mut incoming = BTreeMap::<u32, Vec<u32>>::new();
        let mut flags = BTreeMap::<u32, u8>::new();
        for &p in self.gaps.keys() {
            flags.insert(p, 1);
        }
        for &p in &self.indirect {
            *flags.entry(p).or_default() |= 2;
        }
        for (&p, node) in &self.code {
            if self.guarded_imports.contains_key(&p)
                || self.services.contains_key(&p)
                || node.slot.is_some() && self.services.contains_key(&(p + 4))
            {
                *flags.entry(p).or_default() |= 4;
            }
            for q in node
                .successors()
                .into_iter()
                .chain(self.fixed.get(&p).copied())
            {
                incoming.entry(q).or_default().push(p);
            }
        }
        let mut todo: VecDeque<_> = flags.keys().copied().collect();
        while let Some(p) = todo.pop_front() {
            let mask = flags[&p];
            if let Some(parents) = incoming.get(&p) {
                for &q in parents {
                    let now = flags.entry(q).or_default();
                    if *now & mask != mask {
                        *now |= mask;
                        todo.push_back(q)
                    }
                }
            }
        }
        let rows: BTreeMap<_, _> = roots
            .iter()
            .map(|&pc| (pc, flags.get(&pc).copied().unwrap_or(0)))
            .collect();
        json!({"flags":{"gap":1,"dynamic":2,"service":4},"entries":rows,"instruction_nodes":self.code.len(),
            "gaps":self.gaps,"indirect_sites":self.indirect,"runtime_bindings":self.observations,"guarded_imports":self.guarded_imports,"constant_branches":self.known_branches,"fixed_targets":self.fixed,"guarded_targets":self.candidates,
            "callback_loads":self.callbacks,"services":self.services})
    }
}
