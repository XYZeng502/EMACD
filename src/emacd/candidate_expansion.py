"""Bounded, auditable navigation between indexed methods for defensive triage."""
from collections import defaultdict, deque


def edge_key(edge):
    site = edge.get("site") or {}
    return (edge["src"], edge["dst"], edge["kind"], site.get("callee"), site.get("offset"))


def find_candidates(graph, sites, seeds, ranked, selected, max_hops=3, max_results=6, max_methods=256):
    """Return candidate IDs with their shortest witnessed static call-graph routes."""
    adjacent = defaultdict(list)
    for edge in graph.get("edges", ()):
        src, dst = edge["src"], edge["dst"]
        if src == dst or any("dummyMain" in name for name in (src, dst)):
            continue
        adjacent[src].append((dst, "forward", edge))
        adjacent[dst].append((src, "backward", edge))
    for neighbors in adjacent.values():
        neighbors.sort(key=lambda row: (row[0], row[1], row[2]["kind"], str(edge_key(row[2])[-1])))
    known = set(selected)
    by_method = defaultdict(list)
    for site_id in ranked:
        if site_id not in known:
            by_method[sites[site_id]["caller"]].append(site_id)

    work, visited = deque(), set()
    for seed in seeds:
        method = sites[seed]["caller"]
        if method not in visited:
            work.append((method, seed, []))
            visited.add(method)
    found, local = [], []
    clipped = False
    while work:
        method, seed, path = work.popleft()
        for candidate in by_method[method]:
            bucket = found if path else local
            if len(bucket) == max_results:
                clipped = True
                if path:
                    return found, clipped
                break
            bucket.append({"seed_site_id": seed, "candidate_site_id": candidate,
                           "seed_method": sites[seed]["caller"], "candidate_method": method,
                           "relation": "CALL_GRAPH_NEIGHBOR" if path else "SAME_METHOD",
                           "steps": path})
        if len(path) >= max_hops:
            clipped |= any(next_method not in visited for next_method, _, _ in adjacent[method])
            continue
        for next_method, direction, edge in adjacent[method]:
            if next_method in visited:
                continue
            if len(visited) >= max_methods:
                clipped = True
                break
            visited.add(next_method)
            work.append((next_method, seed, [*path, {"direction": direction, "edge": edge}]))
    return (found + local)[:max_results], clipped or len(found) + len(local) > max_results


def verify_route(fact, graph):
    if fact.get("relation") != "CALL_GRAPH_NEIGHBOR" or not fact.get("steps"):
        return False
    available = {edge_key(e) for e in graph.get("edges", ())}
    method = fact["seed_method"]
    for step in fact["steps"]:
        edge = step["edge"]
        if edge_key(edge) not in available or step["direction"] not in {"forward", "backward"}:
            return False
        start, end = (edge["src"], edge["dst"]) if step["direction"] == "forward" else (edge["dst"], edge["src"])
        if start != method:
            return False
        method = end
    return method == fact["candidate_method"] and method != fact["seed_method"]
