import httpx


async def typed_param(client: httpx.AsyncClient, url: str):
    resp = await client.get(url)
    return resp.status_code


async def with_binding(url: str):
    async with httpx.AsyncClient() as client:
        resp = await client.get(url)
    return resp.json()


class Indexer:
    def _get_client(self):
        return httpx.Client()

    def query(self, index):
        client = self._get_client()
        response = client.search(index=index)
        return response["hits"]

    def query_inline(self, index):
        results = self._get_client().search(index=index)
        for hit in results:
            yield hit

    def query_cached(self):
        search_client = self._search_client
        results = search_client.search(index="x")
        return results["hits"]
