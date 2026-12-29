These are super rough notes I want to attach to the project for posterity.

- Encapsulate using another standard:

   - MPLS + BGP-EPE + BGP-LU, but we need to take care of spreading the labels
     ourselves, and need to store that shared state across all servers in the
     same data centre.
    
   - SRv6, more complex and less secure than just using a GRE header, because we
     may need to pass multiple IPv6 headers. We also need to maintain a mapping
     between SID and nexthop.

- Aggregating RTT per-NLRI for each nexthop insead of globally for all
   nexthops (on the metal):

   - Different NLRIs can have wildly different paths going through the same
     nexthop, if we merge their RTTs, the fidelity of the signal is lowered.

- eBPF maps aren’t pinned:

   - We don’t want stale routing decisions when the daemon restarts.

- We need to probe all nexthops for an NLRI, so we get RTT measurements for
  all nexthops, this means some traffic may be degraded, we can get around
  this by:

   - Having some traffic be sacrificial.

   - Replaying sampled customer traffic (so that it’s representative of our
     real use case) to customer origins.

- Pin flows per socket so packets don’t get re-ordered:

   - We need some way to deal with degradation for flows, especially if they’re
     long-lived and a nexthop congests heavily.
    
   - We don’t support socket-less flows, packets coming in that are then routed
     out (?).

- We only support at most four nexthops:

   - Either we just increase the minimum number if we can pay the memory cost.

   - Otherwise, we can rotate nexthops in and out to probe them.

- Steering only works on TCP metrics:

   - We could instrument userspace stack to emit probes which we could pick up.

- Steering mechanism is overblown:

   - We don’t sample nexthops, and we recompute the steering for everything at
     once which does not scale up.

   - QoS can handle cases where a nexthop is congesting and we have not fully
     moved traffic yet, in these cases only sacrifical traffic should take a
     hit.

- It could be safer:

   - Only encapsulate or decapsulate packet if userspace is continually
     incrementing a counter which let’s us know it’s still managing the daemon.

   - We only decapsulate packets which have an IPv6 tunnel header for one of
     our nexthops.

- We can’t encode Link Local addresses as an IPv6 address, so the nexthops
  must be globally routable.
