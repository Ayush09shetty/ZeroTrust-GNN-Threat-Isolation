"""Scoped Mininet ingestion using the existing device/flow API routes."""
from rest_framework.response import Response
from .neo4j_client import neo4j_client


def ingest(request, kind):
    # Existing legacy ingestion is public; Mininet publication requires agent auth.
    if not request.user or not request.user.is_authenticated:
        return Response({"detail": "Authentication required"}, status=401)
    records = request.data.get(kind)
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        return Response({"detail": f"{kind} must be a list of objects"}, status=400)
    if kind == 'devices':
        if any(not str(row.get('id', '')).startswith('mininet:') or row.get('type') not in {'pc', 'switch', 'router', 'server'} for row in records):
            return Response({"detail": "Invalid Mininet node ID or type"}, status=400)
    elif any(not row.get('id') or not str(row.get('source', '')).startswith('mininet:') or not str(row.get('target', '')).startswith('mininet:') for row in records):
        return Response({"detail": "Invalid Mininet link"}, status=400)
    session = neo4j_client.get_session()
    if not session:
        return Response({"detail": "Graph database unavailable"}, status=503)
    try:
        with session:
            with session.begin_transaction(timeout=10) as tx:
                if kind == 'devices':
                    for row in records:
                        tx.run('MERGE (n:MininetNode {id: $id}) SET n.source="mininet", n.name=$name, n.type=$type, n.ip=$ip, n.ips=$ips', id=row['id'], name=row.get('name', row['id']), type=row['type'], ip=row.get('ip'), ips=row.get('ips', []))
                    tx.run('MATCH (n:MininetNode) WHERE NOT n.id IN $ids DETACH DELETE n', ids=[row['id'] for row in records])
                else:
                    endpoints = {r['id'] for r in tx.run('MATCH (n:MininetNode) RETURN n.id AS id')}
                    if any(row['source'] not in endpoints or row['target'] not in endpoints for row in records):
                        return Response({"detail": "Publish nodes before links"}, status=400)
                    for row in records:
                        tx.run('MATCH (a:MininetNode {id:$source}), (b:MininetNode {id:$target}) MERGE (a)-[r:COMMUNICATES_WITH {id:$id}]->(b) SET r.source="mininet", r.source_interface=$si, r.target_interface=$ti', source=row['source'], target=row['target'], id=row['id'], si=row.get('source_interface'), ti=row.get('target_interface'))
                    tx.run('MATCH (:MininetNode)-[r:COMMUNICATES_WITH]->(:MininetNode) WHERE r.source="mininet" AND NOT r.id IN $ids DELETE r', ids=[row['id'] for row in records])
        return Response({"status": "success", "processed": len(records)}, status=201)
    except Exception as error:
        return Response({"detail": str(error)}, status=500)


def read_topology(request):
    session = neo4j_client.get_session()
    if not session:
        return Response({"detail": "Graph database unavailable"}, status=503)
    try:
        with session:
            with session.begin_transaction(timeout=10) as tx:
                nodes = [dict(r['n']) for r in tx.run('MATCH (n:MininetNode) RETURN n')]
                # Prefer the published Mininet graph while preserving legacy data.
                if not nodes and request.query_params.get('source') != 'mininet':
                    return None
                links = [dict(r) for r in tx.run('MATCH (a:MininetNode)-[r:COMMUNICATES_WITH]->(b:MininetNode) RETURN a.id AS source, b.id AS target, r.id AS id, r.source_interface AS source_interface, r.target_interface AS target_interface')]
        for node in nodes:
            node['val'] = 8 if node.get('type') == 'pc' else 15
        return Response({"nodes": nodes, "links": links})
    except Exception as error:
        return Response({"detail": str(error)}, status=500)
