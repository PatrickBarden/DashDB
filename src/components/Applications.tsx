import {
  Activity,
  BriefcaseBusiness,
  CalendarDays,
  ChartNoAxesCombined,
  ChevronRight,
  Globe,
  Layers,
  Network,
  Users,
  X,
} from "lucide-react";
import { applications } from "../config";
import type { DashboardSample } from "../data/contracts";
import { flowIntensities } from "../data/simulation";
import { number, Panel } from "./Primitives";
import s from "../styles/Dashboard.module.css";

const icons = {
  briefcase: BriefcaseBusiness,
  globe: Globe,
  network: Network,
  calendar: CalendarDays,
  chart: ChartNoAxesCombined,
  users: Users,
  layers: Layers,
};
const liveIcons: Record<string, typeof Globe> = {
  vision: Globe,
  clube: BriefcaseBusiness,
  estateia: Users,
  n8n: Network,
  outros: Layers,
};
export default function Applications({
  sample,
  selected,
  setSelected,
  setHighlighted,
}: {
  sample: DashboardSample;
  selected: string | null;
  setSelected: (id: string | null) => void;
  setHighlighted: (id: string | null) => void;
}) {
  const current = sample.applications.find((a) => a.id === selected);
  const live = sample.source !== "simulated";
  const rates = sample.applications.map(
    (app) =>
      live ? (app.sharePercent ?? 0) : app.sqlExecutionsPerSecond.value,
  );
  const intensities = flowIntensities(rates);
  const peakRate = Math.max(0, ...rates.map((rate) => rate ?? 0));
  return (
    <Panel
      title="Aplicações que acessam o banco"
      icon={Activity}
      className={s.applications}
    >
      <div className={s.appColumns}>
        <span>APLICAÇÃO</span>
        <span>PARTICIPAÇÃO</span>
        <span>{live ? "SESSÕES" : "SQL/s"}</span>
      </div>
      <div className={s.appRows}>
        {sample.applications.map((app, i) => {
          const config =
              applications.find((a) => a.id === app.id) ??
              applications[i] ??
              applications[6],
            label = app.name ?? config.name,
            Icon = liveIcons[app.id] ?? icons[config.icon],
            intensity = intensities[i],
            value = rates[i] ?? 0;
          const color =
            value > 0 && value === peakRate
              ? "var(--magenta)"
              : intensity > 0.2
                ? "var(--violet)"
                : "var(--blue)";
          return (
            <button
              key={app.id}
              className={`${s.appRow} ${selected === app.id ? s.appSelected : ""}`}
              aria-pressed={selected === app.id}
              aria-label={
                live
                  ? `${label}: ${number(app.connections ?? null)} sessões, ${number(app.sharePercent)} por cento das conexões`
                  : `${label}: ${number(app.sqlExecutionsPerSecond.value)} SQL/s, ${number(app.sharePercent)} por cento`
              }
              onClick={() => setSelected(selected === app.id ? null : app.id)}
              onMouseEnter={() => setHighlighted(app.id)}
              onMouseLeave={() => setHighlighted(null)}
              onFocus={() => setHighlighted(app.id)}
              onBlur={() => setHighlighted(null)}
              data-testid={`app-${app.id}`}
            >
              <Icon aria-hidden="true" style={{ color }} />
              <span className={s.appName}>{label}</span>
              <span className={s.appBar}>
                <span
                  style={{
                    width: `${app.sharePercent ?? 0}%`,
                    background: `linear-gradient(90deg, ${color}, ${color})`,
                  }}
                />
              </span>
              <span className={s.share}>
                {number(app.sharePercent)}
                {app.sharePercent === null ? "" : "%"}
              </span>
              <span className={s.appRate}>
                {live
                  ? number(app.connections ?? null)
                  : number(app.sqlExecutionsPerSecond.value)}
              </span>
              <ChevronRight className={s.appArrow} aria-hidden="true" />
              <i data-origin={app.id} className={s.flowOrigin} />
            </button>
          );
        })}
      </div>
      <div className={s.appTotal}>
        <span>{live ? "Total de transações" : "Total de execuções"}</span>
        <strong data-testid="total-sql">
          {number(sample.metrics.sql.value, sample.source !== "simulated" ? 2 : 0)}{" "}
          <small>{live ? "transações/s" : "SQL/s"}</small>
        </strong>
      </div>
      {current && (
        <div className={s.appContext} role="status">
          <div>
            <strong>
              {current.name ??
                applications.find((a) => a.id === selected)?.name}
            </strong>
            <span>
              {live
                ? `${number(current.connections ?? null)} sessões · ${number(current.sharePercent)}% das conexões`
                : `${number(current.sqlExecutionsPerSecond.value)} SQL/s · ${number(current.sharePercent)}% do volume`}
            </span>
            <small>
              {live
                ? "Participação nas conexões atuais do PostgreSQL"
                : "Fluxo agregado de execuções SQL"}
            </small>
          </div>
          <button
            onClick={() => setSelected(null)}
            aria-label="Fechar resumo da aplicação"
          >
            <X />
          </button>
        </div>
      )}
    </Panel>
  );
}
