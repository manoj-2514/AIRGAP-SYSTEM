import { el } from './ui.js';

const NS = 'http://www.w3.org/2000/svg';
function svgNode(tag, attrs = {}) { const node = document.createElementNS(NS, tag); Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, String(value))); return node; }

export function barChart(title, description, labels, series, { stacked = false } = {}) {
  const figure = el('figure', 'chart-figure phase-chart'); figure.append(el('h2', 'section-title', title));
  const svg = svgNode('svg', { viewBox: '0 0 680 270', role: 'img', 'aria-label': description });
  const maxVal = Math.max(1, ...labels.map((_, index) => series.reduce((sum, item) => sum + Number(item.values[index] || 0), 0)));
  const left = 52, right = 660, top = 18, bottom = 215, group = (right - left) / Math.max(labels.length, 1), gap = stacked ? 13 : Math.min(18, group * .14), width = Math.max(8, Math.min(50, group - gap));
  for (let i = 0; i <= 4; i += 1) { const y = top + (bottom - top) * i / 4; svg.append(svgNode('line', { x1: left, y1: y, x2: right, y2: y, class: 'chart-gridline' })); }
  labels.forEach((label, index) => {
    let yStack = bottom;
    series.forEach((item, seriesIndex) => {
      const val = Math.max(0, Number(item.values[index]) || 0); const height = Math.max(val ? 2 : 0, (bottom - top) * val / maxVal); const x = left + group * index + group / 2 - (stacked ? width / 2 : (series.length * width + (series.length - 1) * 5) / 2) + (stacked ? 0 : seriesIndex * (width + 5));
      const y = stacked ? yStack - height : bottom - height; if (stacked) yStack -= height;
      svg.append(svgNode('rect', { x, y, width, height, rx: 5, class: `chart-bar ${item.className || ''}`, 'aria-label': `${label}: ${item.name} ${val}` }));
    });
    const text = svgNode('text', { x: left + group * index + group / 2, y: 241, class: 'chart-axis-label', 'text-anchor': 'middle' }); text.textContent = label; svg.append(text);
  });
  figure.append(svg);
  const legend = el('div', 'chart-legend'); series.forEach((item) => { const label = el('span', ''); label.append(el('i', `legend-swatch ${item.className || ''}`), document.createTextNode(item.name)); legend.append(label); }); figure.append(legend); return figure;
}

export function lineChart(title, description, labels, series) {
  const figure = el('figure', 'chart-figure phase-chart'); figure.append(el('h2', 'section-title', title));
  const svg = svgNode('svg', { viewBox: '0 0 680 270', role: 'img', 'aria-label': description }); const left = 52, right = 660, top = 18, bottom = 215;
  const maxVal = Math.max(1, ...series.flatMap((item) => item.values.map((value) => Number(value) || 0)));
  for (let i = 0; i <= 4; i += 1) { const y = top + (bottom - top) * i / 4; svg.append(svgNode('line', { x1: left, y1: y, x2: right, y2: y, class: 'chart-gridline' })); }
  series.forEach((item) => {
    const points = item.values.map((value, index) => `${left + (right - left) * index / Math.max(labels.length - 1, 1)},${bottom - (bottom - top) * (Number(value) || 0) / maxVal}`).join(' ');
    svg.append(svgNode('polyline', { points, class: `chart-line ${item.className || ''}`, fill: 'none' }));
  });
  labels.forEach((label, index) => { const x = left + (right - left) * index / Math.max(labels.length - 1, 1); const text = svgNode('text', { x, y: 241, class: 'chart-axis-label', 'text-anchor': 'middle' }); text.textContent = label; svg.append(text); });
  figure.append(svg); const legend = el('div', 'chart-legend'); series.forEach((item) => { const label = el('span', ''); label.append(el('i', `legend-swatch ${item.className || ''}`), document.createTextNode(item.name)); legend.append(label); }); figure.append(legend); return figure;
}
