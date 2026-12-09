# Policy Based Hashing (PBH) for inner packet hashing on Cisco 8000
# High Level Design Document
### Rev 0.2

# Table of Contents
 * [Revision](#1-revision)

 * [Scope](#2-scope)

 * [Definitions/Abbreviation](#3-definitionsabbreviation)

 * [Overview](#4-overview)

 * [Usecase](#5-usecase)

 * [Requirements](#6-requirements-overview)

 * [Architecture design](#7-architecture-design)

 * [Limitations and open items](#8-limitations-and-open-items)

 * [Configuration and management](#9-configuration-and-management)

 * [Test plan](#10-test-plan)

 * [Example configuration and outputs](#11-example-configuration-and-outputs)

 * [References](#12-references)

# 1 Revision
| Rev | Date | Author | Change Description |
|:---:|:-----------:|:------------------:|-----------------------------------|
| 0.1 | 12/09/2026 | | Initial version |
| 0.2 | 12/09/2026 | | Incorporate Rotterdam SDN appliance requirements from FEAT-47020 |

# 2 Scope
This document is an extension to the PBH feature implementation defined in the
[SONiC PBH HLD](https://github.com/sonic-net/SONiC/blob/master/doc/pbh/pbh-design.md).
The PBH control plane (CLI, YANG, Config DB/State DB schema, `PbhOrch`, ACL orch
extensions) and the data plane test collateral
([inner packet hashing test plan](https://github.com/sonic-net/SONiC/blob/master/doc/ecmp/inner_packet_hashing_test_plan.md))
already exist upstream and are not redefined here.

This document deals with bringing that feature up on the Cisco 8000 platform for
the Rotterdam DPU deployment: the SDK and SAI work required behind the existing
SAI Fine-Grained Hash and ACL hash-action attributes, the configuration required
to meet the flow-affinity requirement of a stateful SDN appliance, and the
validation performed to qualify it.

**In scope:**
1. SDK/NPU support for inner 5-tuple hash field selection and per-flow hash
   profile selection driven by an ACL match
2. SAI support for the Fine-Grained Hash object and the ACL attributes used by
   PBH (`SET_ECMP_HASH_ID` / `SET_LAG_HASH_ID`, GRE key, inner EtherType)
3. Integration of the SDK/SAI deliverable with the SONiC branch for the release,
   and the platform enablement that makes the existing PBH CLI/orchagent path
   work end to end
4. Symmetric inner-packet hashing for the packet formats listed in section 6.2,
   including the Service Tunnel / Private Link format identified by outer GRE
   key 100
5. Hash-result consistency **across two ToRs**, which is what the Rotterdam flow
   affinity requirement actually demands
6. Functional, data plane, warm boot and scale validation using the existing
   upstream test collateral, plus bug fixes found during that validation

**Out of scope:**
1. New PBH functionality, new match fields, new hash fields or CLI changes
   beyond what the upstream PBH HLD already defines
2. CRM support for PBH FG hash resources (explicitly out of scope upstream)
3. Hashing of non-tunnelled traffic, which continues to be governed by the
   regular ECMP/LAG hash configuration
4. The Rotterdam appliance's own forwarding and flow-state behaviour
5. IPv6 inner packets under an IPv6 outer header ("v6 in v6"), which is a new
   requirement not covered by the original design analysis — see section 8.1

Requirements for this feature are tracked in
[FEAT-47020](https://miggbo.atlassian.net/browse/FEAT-47020).

# 3 Definitions/Abbreviation
###### Table 1: Abbreviations
| | |
|--------------------------|--------------------------------|
| ACL | Access Control List |
| CRC | Cyclic Redundancy Check |
| CRM | Critical Resource Monitoring |
| DPU | Data Processing Unit |
| ECMP | Equal-Cost Multi-Path |
| FG | Fine-Grained |
| GRE | Generic Routing Encapsulation |
| LAG | Link Aggregation Group |
| NPU | Network Processing Unit |
| NVGRE | Network Virtualization using Generic Routing Encapsulation |
| OA | Orchestration Agent |
| PBH | Policy Based Hashing |
| PTF | Packet Test Framework |
| SAI | Switch Abstraction Interface |
| SDK | Software Development Kit |
| SDN | Software Defined Networking |
| ToR | Top of Rack |
| VNI/VNID | VxLAN Network Identifier |
| VS | Virtual Switch |
| VxLAN | Virtual eXtensible Local Area Network |

# 4 Overview
PBH allows a user to configure custom hashing for specific packet types. It
installs ACL rules that match a packet type and, on match, select a hash profile
that the NPU uses for ECMP and LAG load balancing. The hash profile is built
from Fine-Grained hash fields, which let the user pick the fields that feed the
hash, a mask for IPv4/IPv6 addresses, and a sequence ID that controls field
ordering and symmetry.

The requirement driving this feature is **flow affinity for a stateful SDN
appliance**, not load distribution. Rotterdam is a DPU appliance that performs
SDN services with stateful flow processing. A Rotterdam appliance only holds
state for the flows it has seen, so if the forward direction of a flow is
steered to Rotterdam1 and the reverse direction to Rotterdam2, the reverse
direction arrives at an appliance with no matching flow state **and is
dropped**. Both directions of every flow must therefore land on the same
Rotterdam appliance.

Three properties of the deployment make this hard, and together they are what
make PBH necessary:

1. **The outer header cannot be used.** Rotterdam1 and Rotterdam2 announce the
   same anycast tunnel IP, so the ToR reaches them through an ECMP group, and
   the outer header is identical for both appliances. The outer header is what
   the route lookup uses; it carries no information that distinguishes the two
   directions of a flow, and the outer tuples vary independently of the flow.
   **Routing is done on the outer header; hashing must be done on the inner
   header.**
2. **The two directions can use different encapsulations.** The forward
   direction may arrive as NVGRE and the reverse direction as VxLAN, with
   different outer addresses in each direction. Only the inner packet is
   common to both directions, with its source and destination fields swapped.
   This is why the GRE key and the VxLAN VNID must **not** contribute to the
   hash: they are encapsulation-specific, so including them would make the two
   directions hash differently even when the inner 5-tuple matches.
3. **The two directions can arrive at different ToRs.** The T1 layer does not
   guarantee that both directions of a flow reach the same ToR: A→B may arrive
   at ToR1 while B→A arrives at ToR2. The symmetry requirement is therefore
   stronger than the usual single-device case. It is not enough for one switch
   to hash a flow and its reverse to the same next hop — **ToR1 and ToR2 must
   independently compute the same result for the same flow.** That requires an
   identical hash seed, an identical hash algorithm, an identical PBH
   configuration, and identical ECMP group membership on both ToRs.

The SONiC side of this feature is complete upstream. What is missing on Cisco
8000 is everything below the SAI boundary, plus the platform enablement that
advertises the capability to SONiC:

* **SDK/NPU.** The NPU must parse past the outer header and the inner Ethernet
  header, build a hash from inner packet fields, and allow an ACL result to
  select which hash profile a matched packet uses.
* **SAI.** `create_hash` with `SAI_HASH_ATTR_FINE_GRAINED_HASH_FIELD_LIST`,
  `create_fine_grained_hash_field` with the native field / IP mask / sequence ID
  attributes, the PBH ACL table match fields, and the `SET_ECMP_HASH_ID` /
  `SET_LAG_HASH_ID` ACL entry actions must be implemented and reported through
  the SAI capability query that `PbhOrch` and `AclOrch` consult.
* **Platform.** The SDK/SAI deliverable has to be merged into the SONiC branch
  for the release and the resulting image has to expose PBH on the hwsku.

Once those are in place, the existing `config pbh` CLI, `PbhOrch`, ACL orch and
YANG model work unmodified, and the feature is qualified by running the upstream
PBH and inner hashing test suites extended with the cross-ToR cases in
section 10.

# 5 Usecase

```
                        +--------+        +--------+
                        |  T1-1  |  ...   |  T1-n  |
                        +--------+        +--------+
                            |   \          /   |
                            |    \        /    |
                            |     \      /     |
                     +-------------+  +-------------+
                     | SONiC ToR1  |  | SONiC ToR2  |
                     +-------------+  +-------------+
                        |        \      /        |
                        |         \    /         |     ECMP links
                        |          \  /          |
                  +------------+    \/    +------------+
                  | Rotterdam1 |----/\----| Rotterdam2 |
                  +------------+          +------------+
                     (anycast tunnel IP announced by both)
```

Rotterdam1 and Rotterdam2 both announce the same tunnel IP — in practice three
or four such IPs. Each ToR therefore installs an ECMP group for that tunnel IP
with one member per Rotterdam, and the hash picks the member.

Consider a bidirectional flow between endpoints A and B that must be serviced by
Rotterdam:

| | Direction A→B | Direction B→A |
|:---|:---|:---|
| Arrives at | SONiC ToR1 | SONiC ToR2 |
| Encapsulation | IPv4 outer NVGRE | IPv4 outer VxLAN |
| Outer tuple | VTEP X → anycast IP | VTEP Y → anycast IP |
| Inner tuple | src A, dst B, sport p, dport q, proto r | src B, dst A, sport q, dport p, proto r |
| Must be steered to | Rotterdam1 | Rotterdam1 |

The two directions share nothing in the outer header, arrive on two different
switches, and use two different encapsulations. The only invariant is the inner
5-tuple, with source and destination swapped. PBH is configured so that:

* an ACL rule matches each encapsulation format and selects a hash profile built
  only from the inner 5-tuple, excluding the GRE key and the VNID
* the inner source and destination address fields share a sequence ID, and the
  inner L4 source and destination port fields share a sequence ID, which makes
  the hash commutative over those pairs and therefore identical for a flow and
  its reverse
* ToR1 and ToR2 carry the same hash seed, the same hash algorithm and the same
  PBH configuration, so both compute the same hash value and select the same
  ECMP member

Traffic in the Rotterdam→T1 direction does not carry the same constraint: it may
be hashed on either the inner or the outer packet, because the appliance has
already applied its flow state by that point.

# 6 Requirements Overview

## 6.1 Functional requirements
 - Both directions of a bidirectional flow transiting a Rotterdam appliance
   shall be steered to the **same** Rotterdam appliance, whether they arrive at
   ToR1 or ToR2
 - For traffic destined to Rotterdam, the hash shall be computed from the
   **inner** packet. Routing shall continue to be performed on the outer header
 - The hash shall be symmetric: a flow and its reverse shall produce the same
   hash value, and therefore select the same ECMP member
 - Symmetry shall hold **across devices**: ToR1 and ToR2 shall compute the same
   hash value, and select the same Rotterdam, for the same flow
 - Symmetry shall hold **across encapsulations**: a flow encapsulated as NVGRE
   in one direction and as VxLAN in the other shall produce the same hash value
   in both directions
 - The hash shall be computed from the inner 5-tuple only: IP protocol, L4
   source port, L4 destination port, inner source address, inner destination
   address. The GRE key and the VxLAN VNID shall **not** contribute to the hash
 - Outer header fields shall not contribute to the hash for packets matched by a
   PBH rule
 - The ECMP hash seed and the LAG hash seed shall be identical on ToR1 and ToR2,
   as shall the hash algorithm and the PBH configuration
 - For traffic in the Rotterdam→T1 direction, either inner or outer hashing is
   acceptable
 - A global hashing configuration is sufficient; per-interface differentiation
   of the PBH policy is not required
 - PBH configuration shall survive warm and fast reboot, and traffic shall
   continue to be hashed correctly across a warm reboot
 - PBH objects shall be creatable, updatable and deletable at runtime, and
   deletion shall release the underlying NPU resources

## 6.2 Packet formats
The following formats must be matched and hashed on the inner packet. The inner
packet begins with an Ethernet header in every case, so the parser must skip the
inner Ethernet header before reaching the inner IP header.

###### Table 2: Packet formats

| # | Outer | Inner | PBH match fields | Hash profile |
|:-:|:------|:------|:-----------------|:-------------|
| 1 | IPv4 NVGRE | IPv4 | `ether_type` 0x0800, `ip_protocol` 0x2f, `inner_ether_type` 0x0800 | inner IPv4 5-tuple |
| 2 | IPv6 NVGRE | IPv4 | `ether_type` 0x86dd, `ipv6_next_header` 0x2f, `inner_ether_type` 0x0800 | inner IPv4 5-tuple |
| 3 | IPv4 VxLAN | IPv4 | `ether_type` 0x0800, `ip_protocol` 0x11, `l4_dst_port` 0x12b5, `inner_ether_type` 0x0800 | inner IPv4 5-tuple |
| 4 | IPv6 VxLAN | IPv4 | `ether_type` 0x86dd, `ipv6_next_header` 0x11, `l4_dst_port` 0x12b5, `inner_ether_type` 0x0800 | inner IPv4 5-tuple |
| 5 | Service Tunnel / Private Link | IPv6 | `gre_key` 0x64/0xffffffff, `inner_ether_type` 0x86dd | inner IPv6, low 32 bits of each address |

Format 5 is distinguished purely by the outer GRE key value 100 (0x64). A packet
matching that key is treated as Service Tunnel / Private Link traffic, its inner
packet is IPv6, and the hash is computed over the **lower 32 bits** of the inner
IPv6 addresses. The GRE key is used only as a match condition and does not
contribute to the hash value.

> **Note:** whether the inner L4 ports and IP protocol participate in the hash
> for format 5, or whether only the masked addresses do, is to be confirmed with
> the requirement owner. The configuration in section 11 includes the full
> 5-tuple, consistent with the other formats.

## 6.3 SAI requirements
No new SAI attributes are introduced. The following existing attributes, which
the upstream PBH HLD already specifies, must be implemented and must be reported
as supported by the SAI capability query:

| API | Function | Attribute |
|:-----|:-------------------------------|:---------------------------------------------------|
| ACL | create_acl_table | SAI_ACL_TABLE_ATTR_FIELD_GRE_KEY |
| | | SAI_ACL_TABLE_ATTR_FIELD_ETHER_TYPE |
| | | SAI_ACL_TABLE_ATTR_FIELD_IP_PROTOCOL |
| | | SAI_ACL_TABLE_ATTR_FIELD_IPV6_NEXT_HEADER |
| | | SAI_ACL_TABLE_ATTR_FIELD_L4_DST_PORT |
| | | SAI_ACL_TABLE_ATTR_FIELD_INNER_ETHER_TYPE |
| | create_acl_entry | SAI_ACL_ENTRY_ATTR_PRIORITY |
| | | SAI_ACL_ENTRY_ATTR_FIELD_GRE_KEY |
| | | SAI_ACL_ENTRY_ATTR_FIELD_ETHER_TYPE |
| | | SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL |
| | | SAI_ACL_ENTRY_ATTR_FIELD_IPV6_NEXT_HEADER |
| | | SAI_ACL_ENTRY_ATTR_FIELD_L4_DST_PORT |
| | | SAI_ACL_ENTRY_ATTR_FIELD_INNER_ETHER_TYPE |
| | | SAI_ACL_ENTRY_ATTR_ACTION_SET_ECMP_HASH_ID |
| | | SAI_ACL_ENTRY_ATTR_ACTION_SET_LAG_HASH_ID |
| | | SAI_ACL_ENTRY_ATTR_ACTION_COUNTER |
| HASH | create_hash | SAI_HASH_ATTR_FINE_GRAINED_HASH_FIELD_LIST |
| | create_fine_grained_hash_field | SAI_FINE_GRAINED_HASH_FIELD_ATTR_NATIVE_HASH_FIELD |
| | | SAI_FINE_GRAINED_HASH_FIELD_ATTR_IPV4_MASK |
| | | SAI_FINE_GRAINED_HASH_FIELD_ATTR_IPV6_MASK |
| | | SAI_FINE_GRAINED_HASH_FIELD_ATTR_SEQUENCE_ID |
| SWITCH | set_switch_attribute | SAI_SWITCH_ATTR_ECMP_DEFAULT_HASH_SEED |
| | | SAI_SWITCH_ATTR_LAG_DEFAULT_HASH_SEED |
| | | SAI_SWITCH_ATTR_ECMP_DEFAULT_HASH_ALGORITHM |

The native hash fields that must be accepted by
`create_fine_grained_hash_field` are `INNER_IP_PROTOCOL`, `INNER_L4_DST_PORT`,
`INNER_L4_SRC_PORT`, `INNER_DST_IPV4`, `INNER_SRC_IPV4`, `INNER_DST_IPV6` and
`INNER_SRC_IPV6`.

The switch attributes are already implemented in `sai/src/sai_switch.cpp`; they
are listed here because the cross-ToR symmetry requirement depends on them and
they must be verified as part of this feature, not assumed.

## 6.4 SONiC requirements
No SONiC-side development is required. The following must hold for the branch
the SDK/SAI deliverable is merged into:

 - `sonic-swss` contains `PbhOrch` and the ACL orch PBH table type
 - `sonic-utilities` contains the `config pbh` and `show pbh` command groups
 - `sonic-yang-models` contains `sonic-pbh.yang`
 - `SwitchOrch` honours the `ecmp_hash_seed` and `lag_hash_seed` fields of
   `SWITCH_TABLE` in APPL_DB, which it maps to
   `SAI_SWITCH_ATTR_ECMP_DEFAULT_HASH_SEED` and
   `SAI_SWITCH_ATTR_LAG_DEFAULT_HASH_SEED`
 - The platform's `sai.profile` and hwsku configuration do not disable the ACL
   stage or the hash resources PBH depends on
 - PBH is not masked out of the image or the hwsku capability set

If any of these are missing on the branch, the gap is closed by picking up the
upstream commits, not by writing new functionality.

## 6.5 Scale requirements
The deployment configuration is small and fixed:

| Object | Count |
|:---|:---|
| PBH table | 1, bound to all front-panel ports (global configuration) |
| PBH rules | 5 — one per packet format in Table 2 |
| PBH hash objects | 2 — one inner IPv4, one inner IPv6 |
| PBH hash fields | 7 — inner IP protocol, inner L4 src/dst port, inner src/dst IPv4, inner src/dst IPv6 |
| ECMP groups for anycast tunnel IPs | 3–4, each with one member per Rotterdam |

The number of PBH rules is bounded by the ingress ACL table capacity, and the
number of hash objects and hash fields by the Fine-Grained Hash resources of the
NPU. Both are comfortably above the counts above, but the headroom is to be
measured during bring-up so the limit is known rather than assumed.

# 7 Architecture Design

## 7.1 Overview
There are no changes to the SONiC architecture described in the upstream PBH
HLD. The configuration path is unchanged:

```
        config pbh / config_db.json
                    |
                    v
             +--------------+
             |   CONFIG DB  |   PBH_TABLE / PBH_RULE / PBH_HASH / PBH_HASH_FIELD
             +--------------+
                    |
                    v
          +---------------------+
          |  PbhOrch / AclOrch  |  orchagent
          +---------------------+
                    |
                    v
             +--------------+
             |   ASIC DB    |
             +--------------+
                    |
                    v
          +---------------------+
          |         SAI         |  <-- platform work: FG hash + ACL hash actions
          +---------------------+
                    |
                    v
          +---------------------+
          |      SDK / NPU      |  <-- platform work: inner-field hash profiles
          +---------------------+
```

`PbhOrch` queries the SAI capability set for each PBH field and publishes the
result into `STATE_DB` under `PBH_CAPABILITIES|*`. Those entries are how the
platform's restrictions reach the user: a field reported without `UPDATE`
capability causes a `config pbh ... update` on that field to be rejected rather
than silently mis-programmed. Making the capability set match the actual NPU
behaviour is therefore part of the SAI work, not a cosmetic detail.

## 7.2 Forwarding decision
For a packet arriving at a ToR destined for the Rotterdam anycast tunnel IP, the
two halves of the forwarding decision use different parts of the packet:

| Decision | Input | Result |
|:---|:---|:---|
| Route lookup | **Outer** destination IP (the anycast tunnel IP) | ECMP group containing one member per Rotterdam |
| Member selection | **Inner** 5-tuple, via the PBH hash profile | Which Rotterdam the packet is sent to |

The PBH ACL rule matches on outer fields (EtherType, IP protocol or IPv6 next
header, L4 destination port, GRE key) and on `inner_ether_type` to identify the
format, and its action installs the hash ID that the ECMP member selection then
uses. The match fields and the hash fields are therefore disjoint: the outer
fields identify *which* hash to use, and only inner fields feed the hash value.

## 7.3 Symmetry
Symmetry is required along three axes, and each is satisfied by a different part
of the configuration.

### 7.3.1 Within a flow — sequence IDs
A flow and its reverse differ by swapping source and destination. The hash is
made insensitive to that swap by giving the source and destination fields of a
pair the same sequence ID, which makes the CRC commutative over those fields:

| Fields | Sequence ID | Effect |
|:---|:---|:---|
| `INNER_IP_PROTOCOL` | 1 | not swapped, ordered first |
| `INNER_L4_SRC_PORT`, `INNER_L4_DST_PORT` | 2 | commutative pair |
| `INNER_SRC_IPV4`, `INNER_DST_IPV4` | 3 | commutative pair |
| `INNER_SRC_IPV6`, `INNER_DST_IPV6` | 4 | commutative pair |

### 7.3.2 Across encapsulations — field selection
The forward and reverse directions of a flow may use different encapsulations.
Five PBH rules match the five formats, but they all point at a hash object built
from the same field list with the same sequence IDs. Because the GRE key and the
VNID are excluded from the hash field list, nothing encapsulation-specific
reaches the hash, and NVGRE-encapsulated and VxLAN-encapsulated copies of the
same inner flow produce the same hash value.

This is the reason the "GRE key and VNID are not hashed" requirement exists.
Including the VNID would be harmless in a single-encapsulation deployment and
breaks the requirement here.

### 7.3.3 Across ToRs — seed, algorithm, configuration and group membership
This is the axis that the upstream feature does not address and that this
deployment depends on. For ToR1 and ToR2 to select the same Rotterdam for the
same flow, four things must match:

1. **Hash seed.** `ecmp_hash_seed` and `lag_hash_seed` must be set to the same
   value on both ToRs. SONiC takes these from `SWITCH_TABLE` in APPL_DB and
   `SwitchOrch` maps them to `SAI_SWITCH_ATTR_ECMP_DEFAULT_HASH_SEED` and
   `SAI_SWITCH_ATTR_LAG_DEFAULT_HASH_SEED`. The seed defaults are not guaranteed
   to be equal across devices, so this must be configured explicitly and
   verified, not left at the default.
2. **Hash algorithm.** `SAI_SWITCH_ATTR_ECMP_DEFAULT_HASH_ALGORITHM` must be the
   same CRC variant on both ToRs.
3. **PBH configuration.** The hash field list, sequence IDs and IP masks must be
   byte-for-byte identical on both ToRs. The rules may differ only in the
   interface list.
4. **ECMP group membership and ordering.** Member selection is an index into the
   group's member list. Two switches that compute the same hash value still
   select different appliances if their groups order the members differently.
   Both ToRs must install the same set of next hops for the anycast tunnel IP,
   and the mapping from hash value to member must be the same on both.

Item 4 is the least obvious and carries the most risk, because member ordering
is typically a consequence of next-hop object creation order, which depends on
the order routes were learned and is not guaranteed to match between two
independently booted switches. **This must be characterised on hardware during
bring-up**; it is covered by the test cases in section 10.5 and is tracked as an
open item in section 8.1.

## 7.4 Service Tunnel / Private Link
Format 5 is matched by the outer GRE key alone: a rule with
`gre_key 0x64/0xffffffff` and `inner_ether_type 0x86dd`. Its hash object uses
`INNER_SRC_IPV6` and `INNER_DST_IPV6` with `ip_mask` `::ffff:ffff`, which selects
the lower 32 bits of each inner IPv6 address, as required. The mask is applied
by the FG hash field, so the NPU hashes only the masked bits.

The GRE key participates in the ACL match but not in the hash, consistent with
section 7.3.2.

## 7.5 SDK and NPU
The NPU must support a hash profile whose input fields are parsed from the inner
header of a tunnelled packet, and an ACL action result that selects which hash
profile is applied to the matched packet:

* Inner header parsing for VxLAN (UDP destination port based) and NVGRE (GRE
  with the key field), for IPv4 and IPv6 outer headers, including skipping the
  **inner Ethernet header** that precedes the inner IP header in both formats
* Selection of inner IP protocol, inner L4 source/destination port and inner
  IPv4/IPv6 source/destination address as hash inputs
* Per-field masking for the inner IPv4/IPv6 addresses
* Field ordering by sequence ID, and commutative treatment of fields that share
  a sequence ID
* An ECMP hash profile and a LAG hash profile selectable per matched flow rather
  than per switch

Hash profiles are allocated when the SAI hash object is created and released
when it is deleted, so repeated create/delete cycles must not leak NPU
resources.

## 7.6 SAI
The Fine-Grained Hash object is handled in `sai_hash.cpp`
(`create_fine_grained_hash_field`, and
`SAI_HASH_ATTR_FINE_GRAINED_HASH_FIELD_LIST` on the hash object). The PBH ACL
table type and the `SET_ECMP_HASH_ID` / `SET_LAG_HASH_ID` entry actions are
handled in the ACL implementation. The work consists of:

1. Merging the SDK/SAI deliverable that implements the attributes listed in
   section 6.3
2. Updating the attribute capability database
   (`sai/res/config/attr_capabilities/`) so the PBH attributes are reported as
   implemented for the target asic families, since this is what `PbhOrch` and
   `AclOrch` use to decide whether to accept the configuration
3. Confirming the objects are covered by warm boot upgrade handling, so a warm
   reboot restores the FG hash fields and the ACL entries that reference them

## 7.7 Integration and platform enablement
The deliverable is an image, not a code change in SONiC:

1. Pick up the SDK release containing the inner-hash support, and the matching
   SAI implementation
2. Merge both into the `sonic-buildimage` branch for the release, updating the
   SDK/SAI version pins for the platform
3. Build the platform image and verify the PBH orchagent path comes up:
   `PBH_CAPABILITIES|*` is populated in `STATE_DB`, and no capability is
   reported as unsupported for a field the test plan exercises
4. Bring up the configuration manually on hardware before handing over to
   automation, as described in section 10.1

# 8 Limitations and open items

## 8.1 Open items
- **IPv6 inner under IPv6 outer ("v6 in v6").** This is a new requirement and
  was not accounted for in the design analysis conducted by the Cisco
  engineering team. It must be studied as a new use case before it can be
  committed. The specific questions are whether the NPU parser can reach the
  inner IPv6 header under an IPv6 outer header plus NVGRE/VxLAN plus the inner
  Ethernet header given its parse-depth limit, whether the inner IPv6 hash
  fields are available at that depth, and what the ACL resource cost is. This
  also determines whether format 5 can be supported with an IPv6 outer header,
  since Service Tunnel / Private Link already has an IPv6 inner packet.
- **ECMP member ordering across ToRs.** As described in section 7.3.3, equal
  hash values on two switches do not by themselves guarantee the same appliance
  is selected. The relationship between hash value and selected member must be
  characterised on hardware, and if it depends on next-hop creation order, a
  mitigation must be identified.
- **Service Tunnel hash field list.** Whether the inner L4 ports and IP protocol
  participate in the hash for format 5, or only the masked IPv6 addresses, is to
  be confirmed with the requirement owner.

## 8.2 Limitations
- CRM does not account for PBH FG hash resources, so FG hash exhaustion is
  reported as a SAI failure at configuration time rather than through
  `show crm resources`
- PBH applies only to packets matched by its ACL rules; traffic that does not
  match continues to use the switch-level ECMP/LAG hash
- The PBH ACL table is an ingress table and consumes ingress ACL resources
  shared with other ACL features on the same ports
- A PBH rule selects a hash for either ECMP or LAG, and the packet action cannot
  be changed to the other kind without re-creating the rule when the platform
  does not report `UPDATE` capability for `packet_action`
- Symmetry depends on configuration that is applied per device. There is no
  mechanism in SONiC that detects or reports a seed, algorithm or PBH
  configuration mismatch between two ToRs; it is the responsibility of the
  configuration management system, and is verified by the test cases in
  section 10.5

# 9 Configuration and management

## 9.1 CLI
No CLI changes. The `config pbh` and `show pbh` command groups defined in the
upstream PBH HLD are used as is:

```
config pbh table       add | update | delete
config pbh rule        add | update field set | update field del | delete
config pbh hash        add | update | delete
config pbh hash-field  add | update | delete

show pbh table | rule | hash | hash-field | statistics
```

## 9.2 Hash seed
The ECMP and LAG hash seeds are not part of the PBH configuration. They are set
through the `ecmp_hash_seed` and `lag_hash_seed` fields of `SWITCH_TABLE` in
APPL_DB, which `SwitchOrch` maps to the corresponding SAI switch attributes. The
same value must be provisioned on ToR1 and ToR2. The exact provisioning
mechanism used in this deployment is to be confirmed during bring-up, and the
resulting value verified on both ToRs as described in section 10.5.

## 9.3 YANG model
No YANG changes. `sonic-pbh.yang` in
[`sonic-yang-models`](https://github.com/sonic-net/sonic-buildimage/tree/master/src/sonic-yang-models/yang-models)
is used as is, and is validated as part of the configuration reload test cases.

## 9.4 DB schema
No schema changes. `PBH_TABLE`, `PBH_RULE`, `PBH_HASH` and `PBH_HASH_FIELD` in
Config DB, and `PBH_CAPABILITIES` in State DB, are as defined in the upstream
PBH HLD. The content of `PBH_CAPABILITIES` is platform dependent and is
established by this effort.

# 10 Test Plan

Validation reuses the existing upstream collateral. No new test framework is
written. New test cases are added only for the cross-ToR requirement, which the
upstream plan does not cover, and for the Service Tunnel format.

## 10.1 Manual bring-up
Performed first, on hardware, before automation is run:

| Step | Goal | Expected results |
|-|-|-|
| Boot the integrated image and inspect `STATE_DB` | PBH capabilities are published | `PBH_CAPABILITIES\|table`, `\|rule`, `\|hash` and `\|hash-field` are present and report the expected capability for every field |
| Apply the configuration from section 11 | Configuration is accepted end to end | `show pbh table/rule/hash/hash-field` reflect the configuration, no ERROR in syslog, ASIC DB contains the ACL table, five ACL entries, two hash objects and seven FG hash field objects |
| Send VxLAN and NVGRE traffic with varying inner 5-tuple toward the anycast tunnel IP | Inner hashing takes effect | Traffic is distributed across both Rotterdam next hops instead of polarising onto one |
| `show pbh statistics` while traffic runs | Flow counters work | Packet and byte counters increment on the matching rule only |
| Delete and re-apply the PBH configuration several times | No resource leak | ASIC DB object count returns to the pre-configuration value after each delete, and re-apply succeeds every time |

## 10.2 SAI level
Exercises the SAI layer directly, independently of SONiC:

| Step | Goal | Expected results |
|-|-|-|
| Create FG hash fields for each of the seven inner native fields | Native field support | Creation succeeds for `INNER_IP_PROTOCOL`, `INNER_L4_DST_PORT`, `INNER_L4_SRC_PORT`, `INNER_DST_IPV4`, `INNER_SRC_IPV4`, `INNER_DST_IPV6`, `INNER_SRC_IPV6` |
| Create FG hash fields with IPv4 and IPv6 masks, including `::ffff:ffff` | Mask support | The mask attribute is accepted and reflected on get |
| Create FG hash fields sharing a sequence ID | Symmetry support | Creation succeeds and the fields are treated as commutative by the hash |
| Create a hash object with `SAI_HASH_ATTR_FINE_GRAINED_HASH_FIELD_LIST` | FG hash object | Hash object is created and the field list is returned on get |
| Create a PBH ACL table and entries with the match fields and hash actions from section 6.3, including a GRE key match | ACL support | Table and entries are created, including `SET_ECMP_HASH_ID`, `SET_LAG_HASH_ID` and `FIELD_GRE_KEY` |
| Set and get the ECMP/LAG hash seed and the ECMP hash algorithm | Seed and algorithm control | Values are accepted and returned unchanged |
| Query capability for every attribute in section 6.3 | Capability reporting is accurate | Every attribute the platform implements is reported as supported, and nothing unimplemented is reported as supported |
| Delete hash, FG hash fields and ACL objects | Clean teardown | All objects are removed and the resources are released |

The existing SAI hash tests under `sai/test/python/hash/` are the starting point
for this tier.

## 10.3 Virtual switch unit tests
The PBH VS tests in `sonic-swss` are run unchanged:

| Step | Goal | Expected results |
|-|-|-|
| PBH interface binding test | Table binds to PORT and LAG | ACL table group members and port bindings are created, and ASIC DB object count returns to baseline after removal |
| PBH basic configuration test | Create/remove of each object type | ASIC DB object count is correct after table, rule, hash and hash field creation and removal |
| PBH basic update test | Update of each object type | ASIC DB object state is correct after table, rule and hash update |
| PBH extended configuration test | Full inner 5-tuple configuration | The complete NVGRE/VxLAN configuration is created and removed cleanly, with the ASIC DB object count returning to baseline |

## 10.4 CLI unit tests
The PBH CLI unit tests in `sonic-utilities` are run unchanged, covering
`config pbh table/rule/hash/hash-field add|update|delete`, the `show pbh`
command group, and the negative cases for invalid object references and
incompatible parameters.

## 10.5 Data plane tests
The upstream
[inner packet hashing test plan](https://github.com/sonic-net/SONiC/blob/master/doc/ecmp/inner_packet_hashing_test_plan.md)
is run on hardware with the PBH configuration applied through the CLI. The
methodology is unchanged: 1000 packets per ECMP next hop are sent with varying
tuples, the received packet count per port is recorded, and the distribution is
required to be within 25% of the expected per-port count.

### 10.5.1 Distribution and inner-tuple sensitivity

| Step | Goal | Expected results |
|-|-|-|
| For each of formats 1–4 in Table 2, vary each inner tuple in turn: inner src IPv4, dst IPv4, L4 src port, L4 dst port, IP protocol | Inner tuples drive the hash | Traffic is distributed across both Rotterdam next hops within the 25% deviation bound, for every format and every varied tuple |
| For format 5, vary the lower 32 bits of the inner IPv6 source and destination addresses | Masked IPv6 hashing | Traffic is distributed across both next hops within the deviation bound |
| For format 5, vary **only the upper 96 bits** of the inner IPv6 addresses | Mask is honoured | All packets are received on a single next hop, since the hashed bits do not change |
| Hold the inner tuples constant and vary each outer tuple in turn, for each format | Outer header does not contribute | All packets are received on a single next hop |
| Hold the inner tuples constant and vary the GRE key and the VxLAN VNID | GRE key and VNID are not hashed | All packets are received on a single next hop |

### 10.5.2 Symmetry — the Rotterdam requirement

| Step | Goal | Expected results |
|-|-|-|
| Send one direction of a flow, record the selected next hop, send the reverse direction on the same ToR | Symmetry within a flow | Both directions select the same Rotterdam |
| Send direction A→B encapsulated as NVGRE and direction B→A encapsulated as VxLAN, on the same ToR | Symmetry across encapsulations | Both directions select the same Rotterdam |
| Repeat the above for every pair of formats in Table 2 that can appear in opposite directions | Full format cross-product | Both directions select the same Rotterdam in every pair |
| Configure ToR1 and ToR2 identically, send direction A→B into ToR1 and direction B→A into ToR2 | **Symmetry across ToRs** | Both ToRs select the same Rotterdam. Repeat over a large set of flows and require 100% agreement — a statistical result is not sufficient here, since any disagreement is a dropped flow |
| Repeat the cross-ToR test after rebooting one ToR, so its routes are learned in a different order | ECMP member ordering is stable | Both ToRs still select the same Rotterdam for every flow. A failure here confirms the open item in section 8.1 |
| Set a different `ecmp_hash_seed` on ToR2 and repeat the cross-ToR test | Seed sensitivity is understood | The ToRs disagree, confirming the seed is load-bearing and that the test is actually sensitive to it. Restore the matching seed afterwards |
| Verify `ecmp_hash_seed`, `lag_hash_seed` and the hash algorithm on both ToRs | Configuration consistency | Values are identical on ToR1 and ToR2 |

### 10.5.3 LAG, reboot and runtime

| Step | Goal | Expected results |
|-|-|-|
| Repeat the distribution test with the rule action set to `SET_LAG_HASH` over a LAG | LAG hashing | Traffic is distributed across all LAG members within the deviation bound, and symmetry holds |
| Run inner hashing traffic across a warm reboot, for all formats | Warm boot | Hashing behaves as in the non-warm-boot case and the PBH configuration is intact after the reboot |
| Run inner hashing traffic across a fast reboot and a cold reboot | Reboot persistence | PBH configuration is restored from Config DB, the hash seed is restored, and the same Rotterdam is selected for a given flow before and after the reboot |
| Add and delete PBH rules while traffic is running | Runtime reconfiguration | Hash selection follows the configuration change without traffic loss beyond the expected convergence, and no stale ASIC DB objects remain |
| Remove one Rotterdam from the ECMP group and restore it | Membership change | Flows redistribute as expected, and after restoration both ToRs again agree on the selected Rotterdam for a given flow |

## 10.6 Bug handling
Failures found in any tier are triaged to one of SDK, SAI, SONiC or the test, a
defect is filed against the owning component, and the fix is folded into the
next integration drop. The affected tier is re-run in full after each drop, and
the full set is re-run on the final candidate image before the feature is
declared complete.

# 11 Example configuration and outputs

The configuration below implements the five packet formats of Table 2. It is
applied identically on ToR1 and ToR2 apart from the interface list.

```json
{
    "PBH_HASH_FIELD": {
        "inner_ip_proto": {
            "hash_field": "INNER_IP_PROTOCOL",
            "sequence_id": "1"
        },
        "inner_l4_dst_port": {
            "hash_field": "INNER_L4_DST_PORT",
            "sequence_id": "2"
        },
        "inner_l4_src_port": {
            "hash_field": "INNER_L4_SRC_PORT",
            "sequence_id": "2"
        },
        "inner_dst_ipv4": {
            "hash_field": "INNER_DST_IPV4",
            "ip_mask": "255.255.255.255",
            "sequence_id": "3"
        },
        "inner_src_ipv4": {
            "hash_field": "INNER_SRC_IPV4",
            "ip_mask": "255.255.255.255",
            "sequence_id": "3"
        },
        "inner_dst_ipv6": {
            "hash_field": "INNER_DST_IPV6",
            "ip_mask": "::ffff:ffff",
            "sequence_id": "4"
        },
        "inner_src_ipv6": {
            "hash_field": "INNER_SRC_IPV6",
            "ip_mask": "::ffff:ffff",
            "sequence_id": "4"
        }
    },
    "PBH_HASH": {
        "inner_v4_hash": {
            "hash_field_list": [
                "inner_ip_proto",
                "inner_l4_dst_port",
                "inner_l4_src_port",
                "inner_dst_ipv4",
                "inner_src_ipv4"
            ]
        },
        "inner_v6_hash": {
            "hash_field_list": [
                "inner_ip_proto",
                "inner_l4_dst_port",
                "inner_l4_src_port",
                "inner_dst_ipv6",
                "inner_src_ipv6"
            ]
        }
    },
    "PBH_RULE": {
        "pbh_table|service_tunnel": {
            "priority": "3",
            "gre_key": "0x64/0xffffffff",
            "inner_ether_type": "0x86dd",
            "hash": "inner_v6_hash",
            "packet_action": "SET_ECMP_HASH",
            "flow_counter": "ENABLED"
        },
        "pbh_table|nvgre_v4_outer_v4_inner": {
            "priority": "2",
            "ether_type": "0x0800",
            "ip_protocol": "0x2f",
            "inner_ether_type": "0x0800",
            "hash": "inner_v4_hash",
            "packet_action": "SET_ECMP_HASH",
            "flow_counter": "ENABLED"
        },
        "pbh_table|nvgre_v6_outer_v4_inner": {
            "priority": "2",
            "ether_type": "0x86dd",
            "ipv6_next_header": "0x2f",
            "inner_ether_type": "0x0800",
            "hash": "inner_v4_hash",
            "packet_action": "SET_ECMP_HASH",
            "flow_counter": "ENABLED"
        },
        "pbh_table|vxlan_v4_outer_v4_inner": {
            "priority": "1",
            "ether_type": "0x0800",
            "ip_protocol": "0x11",
            "l4_dst_port": "0x12b5",
            "inner_ether_type": "0x0800",
            "hash": "inner_v4_hash",
            "packet_action": "SET_ECMP_HASH",
            "flow_counter": "ENABLED"
        },
        "pbh_table|vxlan_v6_outer_v4_inner": {
            "priority": "1",
            "ether_type": "0x86dd",
            "ipv6_next_header": "0x11",
            "l4_dst_port": "0x12b5",
            "inner_ether_type": "0x0800",
            "hash": "inner_v4_hash",
            "packet_action": "SET_ECMP_HASH",
            "flow_counter": "ENABLED"
        }
    },
    "PBH_TABLE": {
        "pbh_table": {
            "interface_list": [
                "Ethernet0",
                "Ethernet4",
                "PortChannel0001",
                "PortChannel0002"
            ],
            "description": "Rotterdam inner packet hashing"
        }
    }
}
```

The service tunnel rule carries the highest priority so that a packet with outer
GRE key 100 is classified as Service Tunnel / Private Link before it can match
the generic NVGRE rule, which would otherwise also match it.

The equivalent configuration through the CLI, which is the path the tests use:

```bash
config pbh hash-field add 'inner_ip_proto'    --hash-field 'INNER_IP_PROTOCOL' --sequence-id '1'
config pbh hash-field add 'inner_l4_dst_port' --hash-field 'INNER_L4_DST_PORT' --sequence-id '2'
config pbh hash-field add 'inner_l4_src_port' --hash-field 'INNER_L4_SRC_PORT' --sequence-id '2'
config pbh hash-field add 'inner_dst_ipv4'    --hash-field 'INNER_DST_IPV4' --ip-mask '255.255.255.255' --sequence-id '3'
config pbh hash-field add 'inner_src_ipv4'    --hash-field 'INNER_SRC_IPV4' --ip-mask '255.255.255.255' --sequence-id '3'
config pbh hash-field add 'inner_dst_ipv6'    --hash-field 'INNER_DST_IPV6' --ip-mask '::ffff:ffff' --sequence-id '4'
config pbh hash-field add 'inner_src_ipv6'    --hash-field 'INNER_SRC_IPV6' --ip-mask '::ffff:ffff' --sequence-id '4'

config pbh hash add 'inner_v4_hash' \
--hash-field-list 'inner_ip_proto,inner_l4_dst_port,inner_l4_src_port,inner_dst_ipv4,inner_src_ipv4'
config pbh hash add 'inner_v6_hash' \
--hash-field-list 'inner_ip_proto,inner_l4_dst_port,inner_l4_src_port,inner_dst_ipv6,inner_src_ipv6'

config pbh table add 'pbh_table' \
--interface-list 'Ethernet0,Ethernet4,PortChannel0001,PortChannel0002' \
--description 'Rotterdam inner packet hashing'

config pbh rule add 'pbh_table' 'service_tunnel' \
--priority '3' \
--gre-key '0x64/0xffffffff' \
--inner-ether-type '0x86dd' \
--hash 'inner_v6_hash' \
--packet-action 'SET_ECMP_HASH' \
--flow-counter 'ENABLED'

config pbh rule add 'pbh_table' 'vxlan_v4_outer_v4_inner' \
--priority '1' \
--ether-type '0x0800' \
--ip-protocol '0x11' \
--l4-dst-port '0x12b5' \
--inner-ether-type '0x0800' \
--hash 'inner_v4_hash' \
--packet-action 'SET_ECMP_HASH' \
--flow-counter 'ENABLED'
```

Expected outputs after the configuration is applied:

```
admin@sonic:~$ show pbh hash-field
Name               Field              Mask             Sequence    Symmetric
-----------------  -----------------  ---------------  ----------  -----------
inner_ip_proto     INNER_IP_PROTOCOL                   1           No
inner_l4_dst_port  INNER_L4_DST_PORT                   2           Yes
inner_l4_src_port  INNER_L4_SRC_PORT                   2           Yes
inner_dst_ipv4     INNER_DST_IPV4     255.255.255.255  3           Yes
inner_src_ipv4     INNER_SRC_IPV4     255.255.255.255  3           Yes
inner_dst_ipv6     INNER_DST_IPV6     ::ffff:ffff      4           Yes
inner_src_ipv6     INNER_SRC_IPV6     ::ffff:ffff      4           Yes

admin@sonic:~$ show pbh hash
Name           Hash field
-------------  -----------------
inner_v4_hash  inner_ip_proto
               inner_l4_dst_port
               inner_l4_src_port
               inner_dst_ipv4
               inner_src_ipv4
inner_v6_hash  inner_ip_proto
               inner_l4_dst_port
               inner_l4_src_port
               inner_dst_ipv6
               inner_src_ipv6

admin@sonic:~$ show pbh table
Name       Interface        Description
---------  ---------------  ------------------------------
pbh_table  Ethernet0        Rotterdam inner packet hashing
           Ethernet4
           PortChannel0001
           PortChannel0002

admin@sonic:~$ show pbh rule
Table      Rule                       Priority    Match                               Hash           Action         Counter
---------  -------------------------  ----------  ----------------------------------  -------------  -------------  ---------
pbh_table  service_tunnel             3           gre_key:           0x64/0xffffffff  inner_v6_hash  SET_ECMP_HASH  ENABLED
                                                  inner_ether_type:  0x86dd
pbh_table  nvgre_v4_outer_v4_inner    2           ether_type:        0x0800           inner_v4_hash  SET_ECMP_HASH  ENABLED
                                                  ip_protocol:       0x2f
                                                  inner_ether_type:  0x0800
pbh_table  nvgre_v6_outer_v4_inner    2           ether_type:        0x86dd           inner_v4_hash  SET_ECMP_HASH  ENABLED
                                                  ipv6_next_header:  0x2f
                                                  inner_ether_type:  0x0800
pbh_table  vxlan_v4_outer_v4_inner    1           ether_type:        0x0800           inner_v4_hash  SET_ECMP_HASH  ENABLED
                                                  ip_protocol:       0x11
                                                  l4_dst_port:       0x12b5
                                                  inner_ether_type:  0x0800
pbh_table  vxlan_v6_outer_v4_inner    1           ether_type:        0x86dd           inner_v4_hash  SET_ECMP_HASH  ENABLED
                                                  ipv6_next_header:  0x11
                                                  l4_dst_port:       0x12b5
                                                  inner_ether_type:  0x0800

admin@sonic:~$ show pbh statistics
Table      Rule                       Packets count (Rx)    Bytes count (Rx)
---------  -------------------------  --------------------  ------------------
pbh_table  service_tunnel             0                     0
pbh_table  nvgre_v4_outer_v4_inner    0                     0
pbh_table  nvgre_v6_outer_v4_inner    0                     0
pbh_table  vxlan_v4_outer_v4_inner    0                     0
pbh_table  vxlan_v6_outer_v4_inner    0                     0
```

The platform capabilities published by `PbhOrch`, and the hash seed, are the two
things to compare between ToR1 and ToR2 when debugging an asymmetry:

```bash
redis-cli -n 6 HGETALL 'PBH_CAPABILITIES|table'
redis-cli -n 6 HGETALL 'PBH_CAPABILITIES|rule'
redis-cli -n 6 HGETALL 'PBH_CAPABILITIES|hash'
redis-cli -n 6 HGETALL 'PBH_CAPABILITIES|hash-field'

redis-cli -n 0 HGETALL 'SWITCH_TABLE:switch' | grep -A1 hash_seed
```

# 12 References

| Document | Link |
|:---|:---|
| SONiC PBH HLD | https://github.com/sonic-net/SONiC/blob/master/doc/pbh/pbh-design.md |
| Inner packet hashing test plan | https://github.com/sonic-net/SONiC/blob/master/doc/ecmp/inner_packet_hashing_test_plan.md |
| Feature requirements | https://miggbo.atlassian.net/browse/FEAT-47020 |
| SONiC VxLAN HLD | https://github.com/sonic-net/SONiC/blob/master/doc/vxlan/Vxlan_hld.md |
| SONiC YANG models | https://github.com/sonic-net/sonic-buildimage/tree/master/src/sonic-yang-models/yang-models |
| SWSS schema | https://github.com/sonic-net/sonic-swss/blob/master/doc/swss-schema.md |
