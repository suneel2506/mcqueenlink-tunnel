import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { RequestMethodBucket, StatusDistribution, TrafficPoint } from '../../types';
import { useTheme } from '../../contexts/ThemeContext';

export const TrafficAreaChart: React.FC<{
  data: TrafficPoint[];
  metric: 'bandwidth' | 'requests';
  height?: number;
}> = ({ data, metric, height = 260 }) => {
  const { theme } = useTheme();
  const gridColor = theme === 'dark' ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)';
  const tickColor = theme === 'dark' ? '#94a3b8' : '#475569';
  const tooltipBg = theme === 'dark' ? '#0f1729' : '#ffffff';
  const tooltipBorder = theme === 'dark' ? '#1e293b' : '#cbd5e1';

  return (
    <div style={{ width: '100%', height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 22, left: -8, bottom: 0 }}>
          <defs>
            <linearGradient id="mqlOrangeGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#f97316" stopOpacity={0.32} />
              <stop offset="95%" stopColor="#f97316" stopOpacity={0.02} />
            </linearGradient>
            <linearGradient id="mqlCyanGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.28} />
              <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
          <XAxis
            dataKey="time"
            padding={{ left: 6, right: 12 }}
            tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: tooltipBg,
              border: `1px solid ${tooltipBorder}`,
              borderRadius: '10px',
              fontSize: '12px',
              fontFamily: 'JetBrains Mono',
            }}
          />
          {metric === 'bandwidth' ? (
            <>
              <Area
                type="monotone"
                dataKey="outboundMbps"
                name="Outbound (Mbps)"
                stroke="#f97316"
                strokeWidth={2}
                fill="url(#mqlOrangeGrad)"
              />
              <Area
                type="monotone"
                dataKey="inboundMbps"
                name="Inbound (Mbps)"
                stroke="#06b6d4"
                strokeWidth={2}
                fill="url(#mqlCyanGrad)"
              />
            </>
          ) : (
            <>
              <Area
                type="monotone"
                dataKey="requests"
                name="Requests"
                stroke="#f97316"
                strokeWidth={2}
                fill="url(#mqlOrangeGrad)"
              />
              <Area
                type="monotone"
                dataKey="errors"
                name="Errors"
                stroke="#ef4444"
                strokeWidth={1.75}
                fillOpacity={0}
              />
            </>
          )}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};

export const RequestDistributionChart: React.FC<{
  data: StatusDistribution[];
  seriesLabel?: string;
  height?: number;
}> = ({ data, seriesLabel = 'Requests', height = 220 }) => {
  const { theme } = useTheme();
  const gridColor = theme === 'dark' ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)';
  const tickColor = theme === 'dark' ? '#94a3b8' : '#475569';
  const tooltipBg = theme === 'dark' ? '#0f1729' : '#ffffff';
  const tooltipBorder = theme === 'dark' ? '#1e293b' : '#cbd5e1';

  return (
    <div style={{ width: '100%', height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -10, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
          <XAxis
            dataKey="code"
            tick={{ fill: tickColor, fontSize: 12, fontFamily: 'JetBrains Mono' }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: tooltipBg,
              border: `1px solid ${tooltipBorder}`,
              borderRadius: '10px',
              fontSize: '12px',
              fontFamily: 'JetBrains Mono',
            }}
          />
          <Bar dataKey="count" name={seriesLabel} radius={[6, 6, 0, 0]} maxBarSize={44}>
            {data.map((entry) => (
              <Cell key={entry.code} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};

const METHOD_COLORS = ['#06b6d4', '#f97316', '#3b82f6', '#8b5cf6', '#10b981'];

export const MethodDistributionBarChart: React.FC<{
  data: RequestMethodBucket[];
  height?: number;
}> = ({ data, height = 220 }) => {
  const { theme } = useTheme();
  const gridColor = theme === 'dark' ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)';
  const tickColor = theme === 'dark' ? '#94a3b8' : '#475569';
  const tooltipBg = theme === 'dark' ? '#0f1729' : '#ffffff';
  const tooltipBorder = theme === 'dark' ? '#1e293b' : '#cbd5e1';

  return (
    <div style={{ width: '100%', height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -10, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
          <XAxis
            dataKey="method"
            tick={{ fill: tickColor, fontSize: 12, fontFamily: 'JetBrains Mono' }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: tickColor, fontSize: 11, fontFamily: 'JetBrains Mono' }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: tooltipBg,
              border: `1px solid ${tooltipBorder}`,
              borderRadius: '10px',
              fontSize: '12px',
              fontFamily: 'JetBrains Mono',
            }}
          />
          <Bar dataKey="count" name="Requests" radius={[6, 6, 0, 0]} maxBarSize={44}>
            {data.map((entry, idx) => (
              <Cell key={entry.method} fill={METHOD_COLORS[idx % METHOD_COLORS.length]} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};
