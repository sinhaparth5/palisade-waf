import { useState } from "react";
import { FormRow, labelMono } from "@/components/layout/Page";
import { Num, Toggle, field, fieldError, help } from "@/features/rules/shared";
import { cn } from "@/lib/utils";
import { Choice, TabForm, code, num, saved, str } from "./form";
import { lines, useSetService, type Backends, type Hosts, type MQTT, type RateLimit, type Service } from "./api";

// The routing tabs: rate limit, backends, extra hostnames and the MQTT broker.

const mono = cn(field, "font-mono");

export function RateLimitTab({ s }: { s: Service }) {
  const save = useSetService<RateLimit>(s.id, "rate-limit");
  const e = save.error;
  const r = s.rate_limit;
  return (
    <TabForm
      intro="Per client, on top of the global limit. Set 0 or leave blank to fall through to the global limit from Settings."
      pending={save.isPending}
      error={e}
      fields={["rps", "burst", "path_rules"]}
      onSubmit={(f) => save.mutate({ rps: num(f, "rps"), burst: num(f, "burst"), path_rules: str(f, "path_rules") }, { onSuccess: saved })}
    >
      <div className="grid grid-cols-2 gap-3">
        <FormRow label="Requests / second" error={fieldError(e, "rps")}>
          <input name="rps" type="number" min={0} step={0.1} defaultValue={r.rps || ""} placeholder="e.g. 10" className={field} />
        </FormRow>
        <FormRow label="Burst" error={fieldError(e, "burst")}>
          <input name="burst" type="number" min={0} defaultValue={r.burst || ""} placeholder="auto (2× RPS)" className={field} />
        </FormRow>
      </div>
      <FormRow
        label="Path limits"
        error={fieldError(e, "path_rules")}
        help={
          <>
            One <span className="font-mono">METHOD /path rate burst</span> per line. <span className="font-mono">*</span> matches any method; the path is a prefix and the longest match wins. Rate is{" "}
            <span className="font-mono">N/s</span>, <span className="font-mono">N/m</span> or <span className="font-mono">N/h</span> per client IP. Add{" "}
            <span className="font-mono">key=header:X-Api-Key</span>, <span className="font-mono">key=cookie:session</span> or <span className="font-mono">key=jwt:sub</span> to count per that value instead; without it a request
            counts per IP. Use a header or cookie your backend checks, since a client can change it.
          </>
        }
      >
        <textarea name="path_rules" rows={4} spellCheck={false} defaultValue={r.path_rules} placeholder={"POST /password-reset 5/h 3\n* /search 2/s 10\nGET /export 10/m 2"} className={mono} />
      </FormRow>
    </TabForm>
  );
}

export function BackendsTab({ s }: { s: Service }) {
  const save = useSetService<Backends>(s.id, "backends");
  const e = save.error;
  const b = s.backends;
  return (
    <TabForm
      intro="Requests are spread across every backend listed. A backend that stops answering leaves the rotation, and GET or HEAD requests that hit it are retried once on another backend."
      locked={s.docker}
      pending={save.isPending}
      error={e}
      fields={["urls", "lb_policy", "health_path", "health_interval", "ca"]}
      onSubmit={(f) =>
        save.mutate(
          { urls: lines(str(f, "urls")), lb_policy: str(f, "lb_policy") as Backends["lb_policy"], health_path: str(f, "health_path"), health_interval: num(f, "health_interval"), ca: str(f, "ca") },
          { onSuccess: saved },
        )
      }
    >
      <FormRow label="Backends, one per line" error={fieldError(e, "urls")} help="The first is the primary. All must share the same base path.">
        <textarea name="urls" rows={4} defaultValue={b.urls.join("\n")} placeholder={"http://10.0.0.5:3000\nhttp://10.0.0.6:3000"} className={mono} />
      </FormRow>
      <fieldset className="flex flex-col gap-2">
        <legend className={cn(labelMono, "mb-2")}>Balancing</legend>
        {(
          [
            ["round_robin", "Round robin", "Each backend takes the next request in turn."],
            ["least_conn", "Least connections", "Each request goes to the backend with the fewest requests in progress. Better when some requests are much slower than others."],
          ] as const
        ).map(([v, t, d]) => (
          <Choice key={v} name="lb_policy" value={v} on={b.lb_policy === v} title={t} copy={d} />
        ))}
        {fieldError(e, "lb_policy") && <p className="text-xs text-red-600">{fieldError(e, "lb_policy")}</p>}
      </fieldset>
      <div className="grid grid-cols-2 gap-3">
        <FormRow label="Health check path" error={fieldError(e, "health_path")}>
          <input name="health_path" defaultValue={b.health_path} placeholder="/healthz" autoComplete="off" className={mono} />
        </FormRow>
        <FormRow label="Every (seconds)" error={fieldError(e, "health_interval")}>
          <input name="health_interval" type="number" min={1} max={3600} defaultValue={b.health_interval || ""} placeholder="10" className={field} />
        </FormRow>
      </div>
      <p className={cn(help, "leading-normal")}>
        With a path set, each backend is checked on that path and leaves the rotation until it answers 2xx or 3xx again. Leave it blank to judge backends by real traffic only: one that fails sits out for 10 seconds, then gets traffic again.
      </p>
      <FormRow
        label="Trusted backend certificate (PEM)"
        error={fieldError(e, "ca")}
        help="For HTTPS backends with a self-signed or private certificate. Paste the backend's own certificate to accept exactly that one, or your private CA to check the chain and hostname against it. Leave blank to use the system's trusted CAs. Never paste a private key."
      >
        <textarea name="ca" rows={3} spellCheck={false} defaultValue={b.ca} placeholder="-----BEGIN CERTIFICATE-----" className={cn(mono, "text-[12px]")} />
      </FormRow>
    </TabForm>
  );
}

export function HostsTab({ s }: { s: Service }) {
  const save = useSetService<Hosts>(s.id, "hosts");
  const e = save.error;
  const [aliases, setAliases] = useState(s.hosts.aliases.join("\n"));
  const names = [s.host, ...lines(aliases)];
  return (
    <TabForm
      intro={
        <>
          Other hostnames that reach this service, such as <span className="font-mono">www.</span> in front of the main domain. They share every setting and rule, and automatic TLS issues certificates for them too.
        </>
      }
      locked={s.docker}
      pending={save.isPending}
      error={e}
      fields={["aliases", "canonical"]}
      onSubmit={(f) => save.mutate({ aliases: lines(aliases), canonical: str(f, "canonical") }, { onSuccess: saved })}
    >
      <FormRow label="Extra hostnames, one per line" error={fieldError(e, "aliases")}>
        <textarea rows={3} value={aliases} onChange={(ev) => setAliases(ev.target.value)} placeholder="www.example.com" className={mono} />
      </FormRow>
      <FormRow label="Redirect the other names to" error={fieldError(e, "canonical")}>
        <select name="canonical" defaultValue={s.hosts.canonical} className={field}>
          <option value="">Don't redirect, serve every name</option>
          {names.map((n) => (
            <option key={n} value={n}>
              {n}
            </option>
          ))}
        </select>
      </FormRow>
      <div className={cn(help, "border border-line bg-surface p-3 leading-[1.6]")}>
        <p className="mb-1 font-semibold text-ink">Using Cloudflare</p>
        Add a proxied (orange cloud) DNS record for every name, e.g. <span className={code}>www</span> as a CNAME to the main domain. Set SSL/TLS to <strong>Full (strict)</strong>; Flexible loops against this WAF's HTTPS redirect. Automatic TLS works
        through the proxy, or upload a Cloudflare Origin Certificate covering every name on the TLS tab.
      </div>
    </TabForm>
  );
}

export function MQTTTab({ s }: { s: Service }) {
  const save = useSetService<MQTT>(s.id, "mqtt");
  const e = save.error;
  const m = s.mqtt;
  return (
    <TabForm
      intro={
        <>
          Devices connect to Palisade&apos;s MQTT listeners (<code className={code}>--listen-mqtt</code>, <code className={code}>--listen-mqtts</code>) and Palisade passes them on to this broker. Every packet is checked; a malformed one closes the
          connection. IP, country and threat intel rules apply before anything is read, and trusted IPs skip them and the CONNECT rate. Logged as <code className={code}>mqtt_*</code>. Leave the broker blank to turn this off.
        </>
      }
      pending={save.isPending}
      error={e}
      fields={["broker", "connect_per_min", "max_packet_kib", "keepalive_min", "keepalive_max", "max_inflight", "identity", "client_ids", "acl", "retain_topics", "max_qos", "max_levels", "max_subs"]}
      onSubmit={(f) =>
        save.mutate(
          {
            broker: str(f, "broker"),
            default: f.has("default"),
            connect_per_min: num(f, "connect_per_min"),
            max_packet_kib: num(f, "max_packet_kib"),
            keepalive_min: num(f, "keepalive_min"),
            keepalive_max: num(f, "keepalive_max"),
            max_inflight: num(f, "max_inflight"),
            identity: str(f, "identity") as MQTT["identity"],
            client_ids: lines(str(f, "client_ids")),
            acl_on: f.has("acl_on"),
            acl: str(f, "acl"),
            retain_topics: lines(str(f, "retain_topics")),
            max_qos: num(f, "max_qos"),
            max_levels: num(f, "max_levels"),
            max_subs: num(f, "max_subs"),
          },
          { onSuccess: saved },
        )
      }
    >
      <FormRow label="Broker" error={fieldError(e, "broker")} help="tcp://host:1883, or tls://host:8883 to verify the broker's certificate against the system's trusted CAs.">
        <input name="broker" defaultValue={m.broker} placeholder="tcp://mosquitto:1883" autoComplete="off" className={mono} />
      </FormRow>
      <Toggle name="default" label="Default service for plain MQTT and MQTTS without a server name" on={m.default} />
      <p className={cn(help, "leading-normal")}>MQTTS goes to the service whose host or alias matches the TLS server name. Only one service is the default; saving this one takes it from any other.</p>
      <div className="grid grid-cols-2 gap-3">
        <Num name="connect_per_min" label="CONNECTs per minute per client" value={m.connect_per_min} error={e} min={0} max={100000} />
        <Num name="max_packet_kib" label="Max packet KiB" value={m.max_packet_kib} error={e} min={1} max={16384} />
        <Num name="keepalive_min" label="Min keep-alive (s)" value={m.keepalive_min} error={e} min={0} max={65535} />
        <Num name="keepalive_max" label="Max keep-alive (s)" value={m.keepalive_max} error={e} min={0} max={65535} />
        <Num name="max_inflight" label="Max unacknowledged QoS 1/2 messages" value={m.max_inflight} error={e} min={0} max={65535} />
      </div>
      <p className={cn(help, "leading-normal")}>
        0 is no limit. A CONNECT over the rate or outside the keep-alive range is refused with a CONNACK; with a keep-alive bound set, a client asking for none (0) is refused too. A client must send its CONNECT within 10 seconds.
      </p>

      <h3 className={cn(labelMono, "mt-2 text-ink")}>Devices</h3>
      <FormRow label="Identity" error={fieldError(e, "identity")} help="With the client certificate, a device must connect over MQTTS to this service's host name with a certificate from the CA on the TLS tab, and its client id must be the certificate's common name or one of its alternative names. Usernames and passwords always pass through to the broker unchanged.">
        <select name="identity" defaultValue={m.identity} className={field}>
          <option value="">None: any client id</option>
          <option value="cert">Client certificate names the client id</option>
        </select>
      </FormRow>
      <FormRow label="Client ids, one pattern per line" error={fieldError(e, "client_ids")} help="* matches any run of characters. Leave blank to allow any client id.">
        <textarea name="client_ids" rows={2} spellCheck={false} defaultValue={m.client_ids.join("\n")} placeholder={"sensor-*\ngw-eu-*"} className={mono} />
      </FormRow>
      <Toggle name="acl_on" label="Topic rules: deny anything they don't allow" on={m.acl_on} />
      <FormRow
        label="Topic rules"
        error={fieldError(e, "acl")}
        help={
          <>
            One <span className="font-mono">allow|deny pub|sub|all topic/filter</span> per line, the first match wins. <span className="font-mono">%c</span> is the client id and <span className="font-mono">%u</span> the username. A subscription passes
            only if an allow rule covers all of it, so <span className="font-mono">#</span> and <span className="font-mono">$SYS/#</span> need a rule naming them. A refused SUBSCRIBE gets a failure SUBACK; a refused PUBLISH is dropped, and
            MQTT 5 clients get a reason code.
          </>
        }
      >
        <textarea name="acl" rows={4} spellCheck={false} defaultValue={m.acl} placeholder={"allow pub devices/%c/telemetry/#\nallow sub devices/%c/cmd/#"} className={mono} />
      </FormRow>
      <FormRow label="Topics that may be retained, one filter per line" error={fieldError(e, "retain_topics")} help="With topic rules on, a PUBLISH with the retain flag passes only on these topics, so no device can leave a message every new subscriber gets.">
        <textarea name="retain_topics" rows={2} spellCheck={false} defaultValue={m.retain_topics.join("\n")} placeholder="devices/%c/status" className={mono} />
      </FormRow>
      <div className="grid grid-cols-3 gap-3">
        <FormRow label="Max QoS" error={fieldError(e, "max_qos")}>
          <select name="max_qos" defaultValue={String(m.max_qos)} className={field}>
            <option value="2">2</option>
            <option value="1">1</option>
            <option value="0">0</option>
          </select>
        </FormRow>
        <Num name="max_levels" label="Max topic levels" value={m.max_levels} error={e} min={0} max={128} />
        <Num name="max_subs" label="Max subscriptions" value={m.max_subs} error={e} min={0} max={10000} />
      </div>
      <p className={cn(help, "leading-normal")}>A PUBLISH over the max QoS is refused; a SUBSCRIBE asking for more is granted the max. These limits apply with topic rules off too.</p>
    </TabForm>
  );
}
