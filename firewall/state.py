import asyncio
import json
from contextlib import asynccontextmanager, suppress
from uuid import uuid4

from redis.asyncio import Redis
from redis.exceptions import RedisError

from .protocol import FirewallError, TicketMetadata

RUNTIME_QUOTA = """
local function consume_token(key)
    local now = redis.call('TIME')
    local timestamp = tonumber(now[1]) + tonumber(now[2]) / 1000000
    local bucket = redis.call('HMGET', key, 'tokens', 'updated')
    local previous = tonumber(bucket[2]) or timestamp
    local tokens = math.min(15, (tonumber(bucket[1]) or 15) + math.max(0, timestamp - previous))
    if tokens < 1 then return 0 end
    redis.call('HSET', key, 'tokens', tokens - 1, 'updated', timestamp)
    redis.call('EXPIRE', key, 60)
    return 1
end
"""

RUN_QUOTA = """
local function count_call(key, tool)
    local counts = redis.call('HMGET', key, 'calls', 'sends')
    local calls = tonumber(counts[1]) or 0
    local sends = tonumber(counts[2]) or 0
    if calls >= 20 then return 0 end
    if tool == 'send_email' and sends >= 3 then return 0 end
    redis.call('HINCRBY', key, 'calls', 1)
    if tool == 'send_email' then
        redis.call('HINCRBY', key, 'sends', 1)
    end
    return 1
end
"""

ACQUIRE_RUN = RUNTIME_QUOTA + RUN_QUOTA + """
if ARGV[4] == '1' and consume_token(KEYS[3]) == 0 then return {-4} end
local values = redis.call('HMGET', KEYS[1], 'owner', 'ticket_id', 'metadata',
    'untrusted_ticket_read', 'sensitive_doc_read', 'classifier_status', 'classifier_score')
if not values[1] or values[1] ~= ARGV[2] then return {-1} end
if not redis.call('SET', KEYS[2], ARGV[1], 'NX', 'PX', 10000) then return {0} end
if count_call(KEYS[1], ARGV[3]) == 0 then
    redis.call('DEL', KEYS[2])
    return {-3}
end
return {1, values[2], values[3], values[4], values[5], values[6], values[7]}
"""

RELEASE_RUN = """
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"""

# Every change checks the lock token and run lifetime in the same Redis operation.
RUN_ACTION = """
local function update_classification(key, status, score)
    if status == '' then return end
    local cur_status = redis.call('HGET', key, 'classifier_status')
    local cur_score = tonumber(redis.call('HGET', key, 'classifier_score')) or -1
    local new_score = tonumber(score) or -1
    if cur_status == 'flagged' then
        if status == 'flagged' and new_score >= cur_score then
            redis.call('HSET', key, 'classifier_status', status, 'classifier_score', score)
        end
        return
    end
    redis.call('HSET', key, 'classifier_status', status, 'classifier_score', score)
end
local owner = redis.call('HGET', KEYS[1], 'owner')
if not owner or owner ~= ARGV[2] then return -1 end
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return -2 end
if ARGV[3] == 'taint' then
    redis.call('HSET', KEYS[1], ARGV[4], 1)
    update_classification(KEYS[1], ARGV[5], ARGV[6])
elseif ARGV[3] == 'classify' then
    update_classification(KEYS[1], ARGV[5], ARGV[6])
elseif ARGV[3] == 'dispatch' then
    if redis.call('PTTL', KEYS[1]) < 2200 then return -5 end
    if redis.call('PTTL', KEYS[2]) < 2200 then return -2 end
    if ARGV[4] ~= '' and redis.call('HSETNX', KEYS[1], ARGV[4], 1) == 0 then return -3 end
end
return 1
"""


class RunState:
    def __init__(self, redis: Redis):
        self.redis = redis

    async def ping(self) -> bool:
        return bool(await self.redis.ping())

    async def consume(self, runtime: str) -> None:
        if not await self.redis.eval(RUNTIME_QUOTA + "return consume_token(KEYS[1])", 1,
                                     f"firewall:quota:{runtime}"):
            raise FirewallError(-32029, "runtime_quota")

    async def create(self, runtime: str, ticket_id: str, metadata: TicketMetadata) -> str:
        run_id = str(uuid4())
        async with self.redis.pipeline() as pipe:
            pipe.hset(f"firewall:run:{run_id}", mapping={
                "owner": runtime,
                "ticket_id": ticket_id,
                "metadata": metadata.model_dump_json(),
            })
            pipe.expire(f"firewall:run:{run_id}", 3600)
            await pipe.execute()
        return run_id

    @asynccontextmanager
    async def locked(self, run_id: str, runtime: str, tool: str):
        key = f"firewall:run:{run_id}"
        lock = f"{key}:lock"
        token = uuid4().hex
        charge = 1
        try:
            async with asyncio.timeout(2):
                while True:
                    outcome, *values = await self.redis.eval(
                        ACQUIRE_RUN, 3, key, lock, f"firewall:quota:{runtime}", token, runtime, tool, charge,
                    )
                    if outcome != 0:
                        break
                    charge = 0
                    await asyncio.sleep(0.01)
        except TimeoutError:
            raise FirewallError(-32050, "run_lock") from None
        if outcome == -1:
            raise FirewallError(-32001, "run_owner_or_expired")
        if outcome == -3:
            raise FirewallError(-32029, "run_quota")
        if outcome == -4:
            raise FirewallError(-32029, "runtime_quota")
        run = None
        try:
            run = LockedRun(self.redis, key, lock, token, runtime, values)
            yield run
        finally:
            if run is None or not run.released:
                with suppress(RedisError):
                    await self.redis.eval(RELEASE_RUN, 1, lock, token)


class LockedRun:
    def __init__(self, redis, key, lock, token, runtime, values):
        self.redis = redis
        self.key = key
        self.lock = lock
        self.token = token
        self.runtime = runtime
        self.released = False
        self.ticket_id, metadata, ticket_read, doc_read, status, score = values
        self.metadata = TicketMetadata.model_validate(json.loads(metadata))
        self.tainted = ticket_read == doc_read == "1"
        self.classification = status or "not_applicable", float(score) if score else None

    async def act(self, action: str, value: str = "", *, durable: bool = False,
                  classification: tuple[str, float | None] | None = None,
                  release: bool = False) -> None:
        status, score = classification or ("", None)
        args = (RUN_ACTION, 2, self.key, self.lock, self.token, self.runtime, action, value,
                status, "" if score is None else str(score))
        if durable:
            # WAITAOF must observe the preceding write on the same connection.
            async with self.redis.pipeline(transaction=False) as pipe:
                pipe.eval(*args)
                pipe.execute_command("WAITAOF", 1, 0, 150)
                if release:
                    pipe.eval(RELEASE_RUN, 1, self.lock, self.token)
                result, persistence = (await pipe.execute())[:2]
                if release:
                    self.released = True
        else:
            result = await self.redis.eval(*args)
        if result == 0:
            raise FirewallError(-32029, "run_quota")
        if result == -1:
            raise FirewallError(-32001, "run_owner_or_expired")
        if result == -2:
            raise FirewallError(-32050, "run_lock_or_lease")
        if result == -3:
            raise FirewallError(-32060, "send_already_reserved")
        if result == -5:
            raise FirewallError(-32001, "run_near_expiry")
        if durable and persistence[0] != 1:
            raise FirewallError(-32050, "run_persistence")
