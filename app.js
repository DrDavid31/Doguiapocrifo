const STORAGE_KEY = "doguiAwarenessState";
const STATE_VERSION = 1;
const AUDIENCES = ["all", "finance", "hr", "direction", "it"];
const TARGET_TYPES = ["brand", "domain", "person", "campaign", "email", "generic"];
const MAX_TLDS = 16;
const MAX_KEYWORDS = 36;
const MAX_THREAT_RESULTS = 1500;
const MAX_TABLE_ROWS = 100;

const plans = {
  basic: {
    name: "DOGUI Awareness Basico",
    shortName: "Basico",
    tag: "Curso inicial",
    className: "basic",
    summary: "Para empresas que quieren capacitar a todo el personal por primera vez.",
    features: [
      "Curso basico para todos los empleados",
      "Evaluacion final de 5 a 10 preguntas",
      "Calificacion por empleado",
      "Reconocimiento PDF al finalizar",
      "Reporte basico para la empresa"
    ],
    recommendations: [
      "Cerrar la capacitacion inicial del 100% del personal.",
      "Reforzar phishing, contrasenas y reporte de incidentes.",
      "Activar MFA en cuentas corporativas prioritarias."
    ]
  },
  professional: {
    name: "DOGUI Awareness Profesional",
    shortName: "Profesional",
    tag: "Capacitacion continua",
    className: "professional",
    summary: "Para empresas que quieren cursos por area, microcursos mensuales y medicion por equipo.",
    features: [
      "Todo lo incluido en Basico",
      "Cursos para Finanzas, RH, Direccion y TI",
      "Microcursos mensuales de 10 a 15 minutos",
      "Score por empleado y por area",
      "Reporte mensual con recomendaciones"
    ],
    recommendations: [
      "Asignar rutas por area para reducir riesgos especificos.",
      "Programar microcursos mensuales de refuerzo.",
      "Comparar score por area contra el mes anterior."
    ]
  },
  enterprise: {
    name: "DOGUI Awareness Enterprise",
    shortName: "Enterprise",
    tag: "Medicion avanzada",
    className: "enterprise",
    summary: "Para empresas que quieren simulaciones de phishing, dashboard ejecutivo y plan de mejora.",
    features: [
      "Todo lo incluido en Profesional",
      "Simulaciones de phishing autorizadas",
      "Medicion de aperturas, clics, reportes y datos de prueba",
      "Dashboard ejecutivo de riesgo",
      "Reporte mensual avanzado y plan de mejora"
    ],
    recommendations: [
      "Ejecutar simulaciones controladas despues de cada bloque.",
      "Priorizar areas con mayor clic o menor reporte.",
      "Revisar pagos urgentes, validacion bancaria y cuentas criticas."
    ]
  }
};

const areas = {
  general: "General",
  finance: "Finanzas y Administracion",
  hr: "Recursos Humanos",
  direction: "Direccion",
  it: "TI"
};

const courses = [
  {
    id: "basic-course",
    title: "Curso basico para todos los empleados",
    audience: "general",
    duration: "60 min",
    type: "Entrada",
    plans: ["basic", "professional", "enterprise"],
    topics: [
      "Que es la ciberseguridad",
      "Phishing y correos falsos",
      "Fraudes por WhatsApp",
      "Contrasenas seguras",
      "Autenticacion multifactor",
      "Uso seguro del correo corporativo",
      "Archivos y links sospechosos",
      "Proteccion de informacion sensible",
      "Buenas practicas en redes sociales",
      "Que hacer ante un incidente"
    ]
  },
  {
    id: "finance-course",
    title: "Ruta para Finanzas y Administracion",
    audience: "finance",
    duration: "35 min",
    type: "Por area",
    plans: ["professional", "enterprise"],
    topics: [
      "Fraude de transferencias",
      "Facturas falsas",
      "Suplantacion de proveedores",
      "Correos del director",
      "Solicitudes urgentes de pago",
      "Validacion de cuentas bancarias"
    ]
  },
  {
    id: "hr-course",
    title: "Ruta para Recursos Humanos",
    audience: "hr",
    duration: "30 min",
    type: "Por area",
    plans: ["professional", "enterprise"],
    topics: [
      "CVs maliciosos",
      "Documentos falsos",
      "Robo de datos personales",
      "Ofertas laborales falsas",
      "Ingenieria social a candidatos"
    ]
  },
  {
    id: "direction-course",
    title: "Ruta para Direccion",
    audience: "direction",
    duration: "30 min",
    type: "Por area",
    plans: ["professional", "enterprise"],
    topics: [
      "Fraude CEO",
      "Deepfakes",
      "Robo de identidad",
      "Proteccion de cuentas criticas",
      "Viajes y dispositivos",
      "Toma de decisiones ante incidentes"
    ]
  },
  {
    id: "it-course",
    title: "Ruta para TI",
    audience: "it",
    duration: "40 min",
    type: "Por area",
    plans: ["professional", "enterprise"],
    topics: [
      "Gestion de accesos",
      "Hardening basico",
      "MFA",
      "Manejo de incidentes",
      "Respuesta inicial",
      "Respaldo y ransomware"
    ]
  },
  {
    id: "monthly-course",
    title: "Microcursos mensuales",
    audience: "general",
    duration: "10-15 min",
    type: "Mensual",
    plans: ["professional", "enterprise"],
    topics: [
      "Como detectar un correo falso",
      "Como identificar un link sospechoso",
      "Que hacer si recibes un WhatsApp extrano",
      "Como crear contrasenas seguras",
      "Que es MFA y por que importa",
      "Como evitar fraudes con QR",
      "Fraudes con inteligencia artificial",
      "Como reportar un incidente"
    ]
  },
  {
    id: "phishing-course",
    title: "Simulaciones de phishing",
    audience: "general",
    duration: "Campana",
    type: "Medicion",
    plans: ["enterprise"],
    topics: [
      "Factura falsa",
      "Paqueteria falsa",
      "WhatsApp falso de direccion",
      "Cambio de contrasena",
      "Alerta falsa de banco",
      "Documento falso de proveedor"
    ]
  }
];

const questions = [
  {
    text: "Recibes un correo urgente que pide tu contrasena corporativa. Que accion es correcta?",
    options: [
      "Responder para evitar bloqueo de cuenta",
      "Reportarlo y no ingresar credenciales",
      "Reenviarlo a todo el equipo"
    ],
    correct: 1
  },
  {
    text: "Para que sirve MFA?",
    options: [
      "Agregar una segunda verificacion de identidad",
      "Eliminar la necesidad de contrasenas",
      "Permitir que todos usen la misma cuenta"
    ],
    correct: 0
  },
  {
    text: "Un mensaje de WhatsApp pide una transferencia urgente de direccion. Que conviene hacer?",
    options: [
      "Pagar rapido y guardar captura",
      "Validar por un canal oficial antes de actuar",
      "Compartir datos bancarios para confirmar"
    ],
    correct: 1
  },
  {
    text: "Cual es una senal de link sospechoso?",
    options: [
      "Dominio parecido al real pero con letras cambiadas",
      "Que el correo tenga saludo personalizado",
      "Que el link venga en color azul"
    ],
    correct: 0
  },
  {
    text: "Si abriste un archivo sospechoso, que debes hacer?",
    options: [
      "Borrarlo y no avisar para evitar problemas",
      "Reportar de inmediato y seguir el protocolo interno",
      "Mandarlo a otros companeros para revisar"
    ],
    correct: 1
  }
];

const campaigns = [
  {
    id: "invoice",
    name: "Correo falso de factura",
    riskArea: "Finanzas y Administracion",
    base: { opened: 46, clicked: 22, reported: 18, submitted: 5 }
  },
  {
    id: "parcel",
    name: "Correo falso de paqueteria",
    riskArea: "General",
    base: { opened: 54, clicked: 18, reported: 23, submitted: 3 }
  },
  {
    id: "director",
    name: "WhatsApp falso de direccion",
    riskArea: "Direccion",
    base: { opened: 41, clicked: 16, reported: 14, submitted: 4 }
  },
  {
    id: "password",
    name: "Link falso de cambio de contrasena",
    riskArea: "TI",
    base: { opened: 38, clicked: 12, reported: 32, submitted: 2 }
  },
  {
    id: "bank",
    name: "Alerta falsa de banco",
    riskArea: "Finanzas y Administracion",
    base: { opened: 49, clicked: 20, reported: 19, submitted: 6 }
  },
  {
    id: "provider",
    name: "Documento falso de proveedor",
    riskArea: "Administracion",
    base: { opened: 44, clicked: 21, reported: 15, submitted: 5 }
  }
];

const defaultState = {
  selectedPlan: "professional",
  activeAudience: "all",
  company: "Empresa Demo",
  employee: "Nombre del empleado",
  area: "finance",
  courseId: "finance-course",
  employees: 50,
  trained: 43,
  approved: 37,
  completed: false,
  answers: {},
  score: null,
  passed: false,
  campaignId: "invoice",
  simulation: { opened: 46, clicked: 22, reported: 18, submitted: 5, riskArea: "Finanzas y Administracion" },
  intelTarget: "DOGUI Awareness",
  intelTargetType: "brand",
  intelDomain: "dogui.mx",
  brandKeywords: "dogui, dogui awareness, drdavid31, soporte dogui, portal dogui",
  monitoredTlds: "com, mx, net, org, online, site, app",
  phishingListText: "dogui-login.com\nsecure-dogui.online\ndogui-verificacion.site",
  threatResults: [],
  urlAnalysisInput: "https://dogui-seguridad-login.example.com/acceso",
  htmlAnalysisInput: "DOGUI Awareness acceso seguro usuario contrasena iniciar sesion recuperar cuenta",
  urlAnalysis: null,
  apiBaseUrl: "http://127.0.0.1:8000",
  apiScanLimit: 8,
  apiTakeScreenshots: false,
  backendResults: [],
  backendSummary: null,
  ctKeywords: "dogui, sat, cfe, bienestar, banco, gobierno",
  ctHits: [],
  apiDashboard: null,
  apiCampaigns: [],
  apiAlerts: [],
  iocExportFormat: "json",
  clientId: "",
  clientName: "DOGUI Demo",
  clientDomains: "dogui.mx",
  clientSensitivity: "normal",
  monitorInterval: 60,
  monitorStatus: null,
  caseStatus: "Sospechoso",
  analystName: "",
  analystComments: "",
  requiresTakedown: false,
  clientNotified: false,
  apiPhase3Summary: null,
  phaseThreeFindings: [],
  emailSecurity: null,
  intelOwlResult: null
};

let state = loadState();

const elements = {};
let statusTimer = null;

document.addEventListener("DOMContentLoaded", () => {
  bindElements();
  renderAll();
  bindEvents();
});

function bindElements() {
  [
    "planSelect",
    "planCards",
    "courseGrid",
    "audienceTabs",
    "companyInput",
    "employeeInput",
    "areaSelect",
    "courseSelect",
    "employeesInput",
    "completeCourseBtn",
    "courseStatus",
    "questionList",
    "gradeQuizBtn",
    "resetDemoBtn",
    "scoreBox",
    "certEmployee",
    "certCourse",
    "certCompany",
    "certScore",
    "certFolio",
    "certificateMessage",
    "downloadCertificateBtn",
    "campaignSelect",
    "runSimulationBtn",
    "openedMetric",
    "clickedMetric",
    "reportedMetric",
    "submittedMetric",
    "reportSummary",
    "recommendationList",
    "metricEmployees",
    "metricTrained",
    "metricApproval",
    "downloadReportBtn",
    "appStatus",
    "shareReportBtn",
    "exportDataBtn",
    "importDataBtn",
    "importDataInput",
    "intelForm",
    "intelTargetInput",
    "intelTargetTypeSelect",
    "intelDomainInput",
    "brandKeywordsInput",
    "tldInput",
    "generateThreatBtn",
    "exportIntelCsvBtn",
    "intelSourceStatus",
    "urlAnalysisInput",
    "htmlAnalysisInput",
    "analyzeThreatBtn",
    "urlRiskBox",
    "intelVariantMetric",
    "intelHighRiskMetric",
    "intelBlocklistMetric",
    "intelAverageMetric",
    "threatResultsTable",
    "phishingListInput",
    "loadPhishingListBtn",
    "importPhishingListBtn",
    "clearPhishingListBtn",
    "phishingListFileInput",
    "phishingLookupSummary",
    "intentFindings",
    "apiBaseUrlInput",
    "apiScanLimitInput",
    "apiScreenshotToggle",
    "runBackendScanBtn",
    "loadBackendResultsBtn",
    "backendApiSummary",
    "backendResultsTable",
    "ctKeywordsInput",
    "runCtMonitorBtn",
    "loadDashboardBtn",
    "loadCampaignsBtn",
    "phaseTwoSummary",
    "ctHitsList",
    "iocExportFormatSelect",
    "exportIocBtn",
    "loadAlertsBtn",
    "getTakedownBtn",
    "exportStatusBox",
    "clientNameInput",
    "clientDomainsInput",
    "clientSensitivitySelect",
    "monitorIntervalSelect",
    "caseStatusSelect",
    "analystNameInput",
    "analystCommentsInput",
    "requiresTakedownToggle",
    "clientNotifiedToggle",
    "createClientBtn",
    "startMonitorBtn",
    "updateCaseStatusBtn",
    "clientMonitorStatusBox",
    "loadPhaseThreeBtn",
    "enrichLatestIntelOwlBtn",
    "analyzeEmailSecurityBtn",
    "phaseThreeSummary",
    "phaseThreeFindings"
  ].forEach((id) => {
    elements[id] = document.getElementById(id);
  });
}

function bindEvents() {
  elements.planSelect.addEventListener("change", (event) => {
    selectPlan(event.target.value);
  });

  elements.planCards.addEventListener("click", (event) => {
    const button = event.target.closest("[data-select-plan]");
    if (!button) return;
    selectPlan(button.dataset.selectPlan);
  });

  elements.audienceTabs.addEventListener("click", (event) => {
    const button = event.target.closest("[data-audience]");
    if (!button) return;
    state.activeAudience = button.dataset.audience;
    saveState();
    renderCourses();
    renderTabs();
  });

  ["companyInput", "employeeInput", "areaSelect", "courseSelect", "employeesInput"].forEach((id) => {
    elements[id].addEventListener("input", syncFormState);
    elements[id].addEventListener("change", syncFormState);
  });

  elements.completeCourseBtn.addEventListener("click", () => {
    state.completed = true;
    state.trained = clamp(Math.max(state.trained, Math.round(state.employees * 0.86)), 1, state.employees);
    saveState();
    renderTraining();
    renderOverview();
    renderReport();
    announce("Curso marcado como completado.");
  });

  elements.questionList.addEventListener("click", (event) => {
    const button = event.target.closest("[data-question]");
    if (!button) return;
    state.answers[button.dataset.question] = Number(button.dataset.answer);
    saveState();
    renderQuestions();
  });

  elements.gradeQuizBtn.addEventListener("click", gradeQuiz);
  elements.resetDemoBtn.addEventListener("click", resetDemo);
  elements.downloadCertificateBtn.addEventListener("click", downloadCertificatePdf);
  elements.downloadReportBtn.addEventListener("click", downloadReportPdf);
  elements.shareReportBtn.addEventListener("click", copyReportSummary);
  elements.exportDataBtn.addEventListener("click", exportData);
  elements.importDataBtn.addEventListener("click", () => elements.importDataInput.click());
  elements.importDataInput.addEventListener("change", importData);
  elements.intelForm.addEventListener("submit", (event) => event.preventDefault());
  elements.generateThreatBtn.addEventListener("click", generateThreatIntel);
  elements.exportIntelCsvBtn.addEventListener("click", exportThreatCsv);
  elements.analyzeThreatBtn.addEventListener("click", analyzeThreat);
  elements.loadPhishingListBtn.addEventListener("click", loadPhishingList);
  elements.importPhishingListBtn.addEventListener("click", () => elements.phishingListFileInput.click());
  elements.phishingListFileInput.addEventListener("change", importPhishingListFile);
  elements.clearPhishingListBtn.addEventListener("click", clearPhishingList);
  elements.runBackendScanBtn.addEventListener("click", runBackendScan);
  elements.loadBackendResultsBtn.addEventListener("click", loadBackendResults);
  elements.runCtMonitorBtn.addEventListener("click", runCtMonitor);
  elements.loadDashboardBtn.addEventListener("click", loadApiDashboard);
  elements.loadCampaignsBtn.addEventListener("click", loadApiCampaigns);
  elements.exportIocBtn.addEventListener("click", exportIocs);
  elements.loadAlertsBtn.addEventListener("click", loadApiAlerts);
  elements.getTakedownBtn.addEventListener("click", copyLatestTakedown);
  elements.createClientBtn.addEventListener("click", createClientProfile);
  elements.startMonitorBtn.addEventListener("click", startScheduledMonitor);
  elements.updateCaseStatusBtn.addEventListener("click", updateLatestCaseStatus);
  elements.loadPhaseThreeBtn.addEventListener("click", loadPhaseThreeSummary);
  elements.enrichLatestIntelOwlBtn.addEventListener("click", enrichLatestIntelOwl);
  elements.analyzeEmailSecurityBtn.addEventListener("click", analyzeEmailSecurity);

  elements.campaignSelect.addEventListener("change", (event) => {
    state.campaignId = event.target.value;
    const selected = campaigns.find((campaign) => campaign.id === state.campaignId);
    state.simulation = { ...selected.base, riskArea: selected.riskArea };
    saveState();
    renderSimulation();
    renderReport();
  });

  elements.runSimulationBtn.addEventListener("click", runSimulation);
}

function renderAll() {
  renderPlanSelect();
  renderPlans();
  renderTabs();
  renderCourses();
  renderForm();
  renderTraining();
  renderCertificate();
  renderCampaignSelect();
  renderSimulation();
  renderReport();
  renderThreatIntel();
  renderOverview();
  renderIcons();
}

function renderPlanSelect() {
  elements.planSelect.innerHTML = Object.entries(plans)
    .map(([id, plan]) => `<option value="${id}">${escapeHtml(plan.shortName)}</option>`)
    .join("");
  elements.planSelect.value = state.selectedPlan;
}

function renderPlans() {
  elements.planCards.innerHTML = Object.entries(plans)
    .map(([id, plan]) => {
      const isActive = id === state.selectedPlan;
      const features = plan.features.map((feature) => `<li>${escapeHtml(feature)}</li>`).join("");
      return `
        <article class="plan-card ${plan.className}${isActive ? " active" : ""}" aria-label="${escapeHtml(plan.name)}">
          <div class="plan-top">
            <span class="plan-tag">${escapeHtml(plan.tag)}</span>
            <strong class="plan-name">${escapeHtml(plan.name)}</strong>
            <p class="plan-intro">${escapeHtml(plan.summary)}</p>
          </div>
          <ul class="feature-list">${features}</ul>
          <button class="button ${isActive ? "primary" : "ghost"}" type="button" data-select-plan="${id}" aria-pressed="${isActive}">
            <i data-lucide="${isActive ? "check" : "plus"}" aria-hidden="true"></i>
            ${isActive ? "Plan activo" : "Seleccionar"}
          </button>
        </article>
      `;
    })
    .join("");
  renderIcons();
}

function renderTabs() {
  elements.audienceTabs.querySelectorAll("[data-audience]").forEach((button) => {
    const isActive = button.dataset.audience === state.activeAudience;
    button.classList.toggle("active", isActive);
    button.setAttribute("aria-selected", String(isActive));
  });
}

function renderCourses() {
  const filtered = courses.filter((course) => {
    return state.activeAudience === "all" || course.audience === state.activeAudience;
  });

  elements.courseGrid.innerHTML = filtered
    .map((course) => {
      const included = course.plans.includes(state.selectedPlan);
      const topics = course.topics.slice(0, 6).map((topic) => `<li>${escapeHtml(topic)}</li>`).join("");
      return `
        <article class="course-card${included ? "" : " locked"}" aria-disabled="${!included}">
          <div>
            <div class="course-meta">
              <span class="pill">${escapeHtml(course.type)}</span>
              <span class="pill">${escapeHtml(course.duration)}</span>
              <span class="pill ${included ? "" : "lock"}">${included ? "Incluido" : "No incluido"}</span>
            </div>
          </div>
          <h3>${escapeHtml(course.title)}</h3>
          <ul class="topic-list">${topics}</ul>
        </article>
      `;
    })
    .join("");
  renderIcons();
}

function renderForm() {
  elements.companyInput.value = state.company;
  elements.employeeInput.value = state.employee;
  elements.employeesInput.value = state.employees;

  elements.areaSelect.innerHTML = Object.entries(areas)
    .map(([id, area]) => `<option value="${id}">${escapeHtml(area)}</option>`)
    .join("");
  elements.areaSelect.value = state.area;

  renderCourseSelect();
}

function renderCourseSelect() {
  const available = getAvailableCourses();
  if (!available.some((course) => course.id === state.courseId)) {
    state.courseId = available[0].id;
    state.completed = false;
    state.answers = {};
    state.score = null;
    state.passed = false;
  }

  elements.courseSelect.innerHTML = available
    .map((course) => `<option value="${course.id}">${escapeHtml(course.title)}</option>`)
    .join("");
  elements.courseSelect.value = state.courseId;
}

function renderTraining() {
  const selectedCourse = getSelectedCourse();
  elements.courseStatus.textContent = state.completed
    ? `Curso completado: ${selectedCourse.title}`
    : `Curso asignado: ${selectedCourse.title}`;
  renderQuestions();
  renderScore();
}

function renderQuestions() {
  elements.questionList.innerHTML = questions
    .map((question, questionIndex) => {
      const options = question.options
        .map((option, optionIndex) => {
          const selected = state.answers[questionIndex] === optionIndex;
          return `
            <button class="${selected ? "selected" : ""}" type="button" data-question="${questionIndex}" data-answer="${optionIndex}">
              ${escapeHtml(option)}
            </button>
          `;
        })
        .join("");
      return `
        <article class="question-item">
          <strong>${questionIndex + 1}. ${escapeHtml(question.text)}</strong>
          <div class="answer-row">${options}</div>
        </article>
      `;
    })
    .join("");
}

function renderScore() {
  const scoreBox = elements.scoreBox;
  scoreBox.classList.remove("pass", "fail");

  if (state.score === null) {
    scoreBox.innerHTML = `
      <strong>Sin calificacion</strong>
      <span>Completa la evaluacion para liberar el reconocimiento.</span>
    `;
    renderCertificate();
    return;
  }

  scoreBox.classList.add(state.passed ? "pass" : "fail");
  scoreBox.innerHTML = `
    <strong>${state.score}%</strong>
    <span>${state.passed ? "Aprobado. Reconocimiento disponible." : "No aprobado. Refuerza el curso y vuelve a calificar."}</span>
  `;
  renderCertificate();
}

function renderCertificate() {
  const course = getSelectedCourse();
  const folio = getFolio();
  elements.certEmployee.textContent = state.employee || "Empleado";
  elements.certCourse.textContent = course.title;
  elements.certCompany.textContent = state.company || "Empresa";
  elements.certScore.textContent = state.score === null ? "Calificacion pendiente" : `Calificacion ${state.score}%`;
  elements.certFolio.textContent = folio;

  elements.downloadCertificateBtn.disabled = !state.passed;
  elements.certificateMessage.textContent = state.passed
    ? `Reconocimiento listo para ${state.employee || "el empleado"}.`
    : "El reconocimiento se activa con 80% o mas en la evaluacion.";
}

function renderCampaignSelect() {
  elements.campaignSelect.innerHTML = campaigns
    .map((campaign) => `<option value="${campaign.id}">${escapeHtml(campaign.name)}</option>`)
    .join("");
  elements.campaignSelect.value = state.campaignId;
}

function renderSimulation() {
  const isEnterprise = state.selectedPlan === "enterprise";
  elements.runSimulationBtn.disabled = !isEnterprise;
  elements.campaignSelect.disabled = !isEnterprise;
  elements.openedMetric.textContent = `${state.simulation.opened}%`;
  elements.clickedMetric.textContent = `${state.simulation.clicked}%`;
  elements.reportedMetric.textContent = `${state.simulation.reported}%`;
  elements.submittedMetric.textContent = `${state.simulation.submitted}%`;
}

function renderReport() {
  const trainedPct = percentage(state.trained, state.employees);
  const approvalPct = percentage(state.approved, Math.max(state.trained, 1));
  const course = getSelectedCourse();
  const plan = plans[state.selectedPlan];
  const threatResults = Array.isArray(state.threatResults) ? state.threatResults : [];
  const highThreats = threatResults.filter((item) => item.score >= 70).length;
  const listedThreats = threatResults.filter((item) => item.inBlocklist).length;
  const simulationText =
    state.selectedPlan === "enterprise"
      ? `La simulacion activa presenta una tasa de clic del ${state.simulation.clicked}% y un reporte del ${state.simulation.reported}%.`
      : "Las simulaciones avanzadas se activan en el plan Enterprise.";
  const intelText = threatResults.length
    ? `Inteligencia defensiva: ${threatResults.length} variantes revisadas, ${highThreats} de alto riesgo y ${listedThreats} coincidencias en listas cargadas.`
    : "Inteligencia defensiva lista para generar variantes y cruzar indicadores.";

  elements.reportSummary.innerHTML = `
    <div class="summary-card">
      <strong>${escapeHtml(state.company)}</strong><br />
      Durante el mes se capacito al ${trainedPct}% del personal. La aprobacion actual es de ${approvalPct}% y el curso activo es ${escapeHtml(course.title)}.
      ${escapeHtml(simulationText)} ${escapeHtml(intelText)}
    </div>
    <div class="summary-card">
      <strong>Area con mayor riesgo:</strong> ${escapeHtml(state.simulation.riskArea)}<br />
      <strong>Plan activo:</strong> ${escapeHtml(plan.name)}
    </div>
  `;

  elements.recommendationList.innerHTML = plan.recommendations
    .map((recommendation) => `<article>${escapeHtml(recommendation)}</article>`)
    .join("");
}

function renderOverview() {
  elements.metricEmployees.textContent = Number(state.employees).toLocaleString("es-MX");
  elements.metricTrained.textContent = `${percentage(state.trained, state.employees)}%`;
  elements.metricApproval.textContent = `${percentage(state.approved, Math.max(state.trained, 1))}%`;
}

function renderThreatIntel() {
  elements.intelTargetInput.value = state.intelTarget;
  elements.intelTargetTypeSelect.value = state.intelTargetType;
  elements.intelDomainInput.value = state.intelDomain;
  elements.brandKeywordsInput.value = state.brandKeywords;
  elements.tldInput.value = state.monitoredTlds;
  elements.phishingListInput.value = state.phishingListText;
  elements.urlAnalysisInput.value = state.urlAnalysisInput;
  elements.htmlAnalysisInput.value = state.htmlAnalysisInput;

  if (!Array.isArray(state.threatResults) || state.threatResults.length === 0) {
    state.threatResults = buildThreatResults();
  }

  const results = state.threatResults.slice(0, MAX_TABLE_ROWS);
  const highRisk = state.threatResults.filter((item) => item.score >= 70).length;
  const blocklistMatches = state.threatResults.filter((item) => item.inBlocklist).length;
  const averageScore = state.threatResults.length
    ? Math.round(state.threatResults.reduce((total, item) => total + item.score, 0) / state.threatResults.length)
    : 0;

  elements.intelVariantMetric.textContent = state.threatResults.length.toLocaleString("es-MX");
  elements.intelHighRiskMetric.textContent = highRisk.toLocaleString("es-MX");
  elements.intelBlocklistMetric.textContent = blocklistMatches.toLocaleString("es-MX");
  elements.intelAverageMetric.textContent = String(averageScore);

  elements.threatResultsTable.innerHTML = results.length
    ? results
        .map((item) => {
          const level = item.score >= 70 ? "high" : item.score >= 40 ? "medium" : "low";
          return `
            <tr>
              <td>
                <div class="domain-cell">
                  <strong>${escapeHtml(item.domain)}</strong>
                  <span>${escapeHtml(item.root || "sin raiz")}</span>
                </div>
              </td>
              <td>${escapeHtml(item.type)}</td>
              <td><span class="risk-badge ${level}">${item.score}</span></td>
              <td><span class="signal-list">${escapeHtml(item.signals.join(", "))}</span></td>
            </tr>
          `;
        })
        .join("")
    : `<tr><td colspan="4">Sin resultados. Genera un monitoreo para iniciar.</td></tr>`;

  elements.intelSourceStatus.textContent =
    `Motor universal pasivo: ${getTargetTypeLabel(state.intelTargetType)}, variantes, similitud, keywords y cruce de listas.`;
  renderUrlAnalysis();
  renderPhishingSummary();
  renderBackendApi();
}

function generateThreatIntel() {
  syncIntelInputs();
  state.threatResults = buildThreatResults();
  saveState();
  renderThreatIntel();
  announce("Monitoreo de dominios generado.");
}

function syncIntelInputs() {
  state.intelTarget = elements.intelTargetInput.value.trim() || defaultState.intelTarget;
  state.intelTargetType = TARGET_TYPES.includes(elements.intelTargetTypeSelect.value)
    ? elements.intelTargetTypeSelect.value
    : defaultState.intelTargetType;
  state.intelDomain = normalizeDomain(elements.intelDomainInput.value);
  state.brandKeywords = elements.brandKeywordsInput.value.trim() || defaultState.brandKeywords;
  state.monitoredTlds = elements.tldInput.value.trim() || defaultState.monitoredTlds;
  state.phishingListText = elements.phishingListInput.value.trim();
  state.urlAnalysisInput = elements.urlAnalysisInput.value.trim();
  state.htmlAnalysisInput = elements.htmlAnalysisInput.value.trim();
}

function buildThreatResults() {
  const targetDomain = inferTargetDomain(state.intelTarget);
  const baseDomain = normalizeDomain(state.intelDomain) || targetDomain;
  const baseLabel = getBaseLabel(baseDomain) || sanitizeDomainLabel(String(state.intelTarget || "").replace(/\s+/g, "")) || "objetivo";
  const tlds = parseTokenList(state.monitoredTlds).map(cleanTld).filter(Boolean).slice(0, MAX_TLDS);
  const keywords = buildUniversalTerms().slice(0, MAX_KEYWORDS);
  const blocklist = getPhishingSet();
  const candidates = new Map();

  const addCandidate = (label, tld, type) => {
    const cleanLabel = sanitizeDomainLabel(label);
    const cleanSuffix = cleanTld(tld);
    if (!cleanLabel || !cleanSuffix || cleanLabel.length < 2) return;
    const domain = `${cleanLabel}.${cleanSuffix}`.toLowerCase();
    if (domain.length > 253) return;
    const current = candidates.get(domain);
    if (current) {
      current.types.add(type);
      return;
    }
    candidates.set(domain, {
      domain,
      root: cleanLabel,
      types: new Set([type])
    });
  };

  const seedLabels = Array.from(
    new Set(
      [baseLabel, ...keywords.map((keyword) => sanitizeDomainLabel(keyword.replace(/\s+/g, "")))]
        .filter(Boolean)
        .filter((label) => label.length >= 2)
    )
  ).slice(0, 18);

  seedLabels.forEach((seedLabel) => {
    tlds.forEach((tld) => addCandidate(seedLabel, tld, seedLabel === baseLabel ? "tld alterno" : "objetivo universal"));
  });

  seedLabels.slice(0, 8).forEach((seedLabel) => {
    generateLabelMutations(seedLabel).forEach((item) => {
      tlds.forEach((tld) => addCandidate(item.label, tld, item.type));
    });
  });

  keywords.forEach((keyword) => {
    const cleanKeyword = sanitizeDomainLabel(keyword.replace(/\s+/g, ""));
    if (!cleanKeyword || cleanKeyword === baseLabel) return;
    tlds.forEach((tld) => {
      addCandidate(cleanKeyword, tld, "keyword");
      addCandidate(`${cleanKeyword}-${baseLabel}`, tld, "doppelganger");
      addCandidate(`${baseLabel}-${cleanKeyword}`, tld, "doppelganger");
    });
  });

  return Array.from(candidates.values())
    .map((item) => {
      const type = Array.from(item.types).join(" + ");
      const analysis = scoreDomainCandidate(item.domain, baseDomain, keywords, blocklist, type);
      return {
        domain: item.domain,
        root: item.root,
        type,
        score: analysis.score,
        signals: analysis.signals,
        inBlocklist: analysis.inBlocklist
      };
    })
    .sort((a, b) => b.score - a.score || a.domain.localeCompare(b.domain))
    .slice(0, MAX_THREAT_RESULTS);
}

function buildUniversalTerms() {
  const target = String(state.intelTarget || "").trim();
  const baseDomain = normalizeDomain(state.intelDomain);
  const baseLabel = getBaseLabel(baseDomain);
  const emailUser = extractEmailUser(target);
  const rawTerms = [
    target,
    target.replace(/@.*/, ""),
    emailUser,
    baseLabel,
    ...parseTokenList(state.brandKeywords)
  ];
  const expanded = [];

  rawTerms.forEach((term) => {
    const clean = String(term || "").trim().toLowerCase();
    if (!clean) return;
    expanded.push(clean);
    expanded.push(clean.replace(/\s+/g, ""));
    expanded.push(clean.replace(/\s+/g, "-"));
    clean.split(/\s+/).forEach((piece) => {
      if (piece.length > 2) expanded.push(piece);
    });
  });

  if (state.intelTargetType === "person") {
    const parts = target.toLowerCase().split(/\s+/).filter((part) => part.length > 1);
    if (parts.length >= 2) {
      expanded.push(`${parts[0]}${parts[parts.length - 1]}`);
      expanded.push(`${parts[0]}-${parts[parts.length - 1]}`);
    }
  }

  if (state.intelTargetType === "email" && emailUser) {
    expanded.push(emailUser.replace(/[._-]/g, ""));
    expanded.push(emailUser.replace(/[._]/g, "-"));
  }

  return Array.from(
    new Set(
      expanded
        .map((term) => term.replace(/^https?:\/\//, ""))
        .map((term) => term.replace(/[^a-z0-9@\s._-]/g, ""))
        .map((term) => term.trim())
        .filter((term) => term.length >= 2)
    )
  );
}

function inferTargetDomain(value) {
  const domain = normalizeDomain(value);
  if (domain) return domain;
  const emailDomain = String(value || "").match(/@([a-z0-9.-]+\.[a-z]{2,63})/i);
  return emailDomain ? normalizeDomain(emailDomain[1]) : "";
}

function extractEmailUser(value) {
  const match = String(value || "").match(/^([^@\s]+)@/);
  return match ? match[1].toLowerCase() : "";
}

function getTargetTypeLabel(value) {
  const labels = {
    brand: "marca u organizacion",
    domain: "dominio",
    person: "persona o ejecutivo",
    campaign: "campana o evento",
    email: "correo o identidad",
    generic: "keywords libres"
  };
  return labels[value] || labels.generic;
}

function generateLabelMutations(label) {
  const variants = [];
  const replacementMap = {
    a: ["4"],
    b: ["8"],
    e: ["3"],
    g: ["9"],
    i: ["1"],
    l: ["1"],
    o: ["0"],
    s: ["5"],
    m: ["rn"]
  };
  const affixes = ["login", "secure", "seguridad", "verify", "soporte", "account", "portal", "mail"];

  for (let index = 0; index < label.length; index += 1) {
    if (label.length > 4) {
      variants.push({ label: `${label.slice(0, index)}${label.slice(index + 1)}`, type: "omision" });
    }
    variants.push({ label: `${label.slice(0, index)}${label[index]}${label.slice(index)}`, type: "repeticion" });

    if (index < label.length - 1) {
      variants.push({
        label: `${label.slice(0, index)}${label[index + 1]}${label[index]}${label.slice(index + 2)}`,
        type: "transposicion"
      });
    }

    (replacementMap[label[index]] || []).forEach((replacement) => {
      variants.push({
        label: `${label.slice(0, index)}${replacement}${label.slice(index + 1)}`,
        type: "homoglyph"
      });
    });
  }

  for (let index = 2; index < Math.min(label.length - 1, 8); index += 1) {
    variants.push({ label: `${label.slice(0, index)}-${label.slice(index)}`, type: "hyphenation" });
  }

  affixes.forEach((term) => {
    variants.push({ label: `${label}-${term}`, type: "keyword phishing" });
    variants.push({ label: `${term}-${label}`, type: "keyword phishing" });
    variants.push({ label: `${label}${term}`, type: "doppelganger" });
  });

  if (label.includes("-")) {
    variants.push({ label: label.replace(/-/g, ""), type: "doppelganger" });
  }

  generateBitFlipLabels(label).forEach((bitLabel) => {
    variants.push({ label: bitLabel, type: "bitsquatting" });
  });

  const seen = new Set();
  return variants
    .filter((item) => {
      const clean = sanitizeDomainLabel(item.label);
      if (!clean || clean === label || seen.has(clean)) return false;
      seen.add(clean);
      item.label = clean;
      return true;
    })
    .slice(0, 220);
}

function generateBitFlipLabels(label) {
  const output = [];
  for (let index = 0; index < Math.min(label.length, 10); index += 1) {
    const code = label.charCodeAt(index);
    [1, 2, 4, 8].forEach((bit) => {
      const nextChar = String.fromCharCode(code ^ bit).toLowerCase();
      if (/^[a-z0-9-]$/.test(nextChar)) {
        output.push(`${label.slice(0, index)}${nextChar}${label.slice(index + 1)}`);
      }
    });
  }
  return output;
}

function scoreDomainCandidate(domain, baseDomain, keywords, blocklist, type) {
  const baseLabel = getBaseLabel(baseDomain);
  const label = getBaseLabel(domain);
  const tld = getTld(domain);
  const signals = [];
  let score = 8;

  const distance = levenshtein(label, baseLabel);
  if (domain === baseDomain) {
    score = 4;
    signals.push("dominio base");
  }
  if (blocklist.has(domain)) {
    score += 62;
    signals.push("coincidencia en lista");
  }
  if (distance > 0 && distance <= 2) {
    score += 28;
    signals.push(`similitud ${distance}`);
  }
  if (type.includes("homoglyph") || domain.includes("xn--")) {
    score += 24;
    signals.push("homograph/IDN");
  }
  if (type.includes("bitsquatting")) {
    score += 18;
    signals.push("bitsquatting");
  }
  if (type.includes("keyword phishing")) {
    score += 18;
    signals.push("keyword sensible");
  }
  if (label.includes("-")) {
    score += 8;
    signals.push("guion");
  }
  if (/\d/.test(label)) {
    score += 9;
    signals.push("digitos");
  }
  if (/(login|secure|seguridad|verify|account|soporte|portal|mail)/.test(label)) {
    score += 14;
    signals.push("termino de acceso");
  }
  if (["zip", "top", "xyz", "click", "country", "work", "site", "online"].includes(tld)) {
    score += 9;
    signals.push("tld vigilado");
  }
  if (label.length > baseLabel.length + 10) {
    score += 8;
    signals.push("longitud elevada");
  }
  if (shannonEntropy(label) > 3.45) {
    score += 5;
    signals.push("alta entropia");
  }
  if (keywords.some((keyword) => sanitizeDomainLabel(keyword).length > 3 && label.includes(sanitizeDomainLabel(keyword)))) {
    score += 7;
    signals.push("marca/keyword");
  }

  return {
    score: clamp(score, 0, 100),
    signals: signals.length ? Array.from(new Set(signals)).slice(0, 5) : ["sin senales fuertes"],
    inBlocklist: blocklist.has(domain)
  };
}

function analyzeThreat() {
  syncIntelInputs();
  state.urlAnalysis = buildUrlAnalysis();
  saveState();
  renderThreatIntel();
  announce("Analisis de riesgo actualizado.");
}

function buildUrlAnalysis() {
  const urlValue = state.urlAnalysisInput.trim();
  const htmlValue = state.htmlAnalysisInput.trim();
  const domain = normalizeDomain(urlValue);
  const baseDomain = normalizeDomain(state.intelDomain) || inferTargetDomain(state.intelTarget);
  const baseLabel = getBaseLabel(baseDomain) || sanitizeDomainLabel(String(state.intelTarget || "").replace(/\s+/g, ""));
  const keywords = buildUniversalTerms();
  const blocklist = getPhishingSet();
  const text = `${urlValue} ${htmlValue}`.toLowerCase();
  const host = domain || "";
  const signals = [];
  let score = 0;

  if (!urlValue && !htmlValue) {
    return { score: 0, level: "Sin analisis", target: "Sin objetivo", signals: ["sin datos"], domain: "" };
  }

  if (host && blocklist.has(host)) {
    score += 65;
    signals.push("dominio en lista phishing");
  }
  if (host && baseLabel && host !== baseDomain && levenshtein(getBaseLabel(host), baseLabel) <= 2) {
    score += 25;
    signals.push("dominio similar al oficial");
  }
  if (host && baseLabel && host !== baseDomain && host.includes(baseLabel)) {
    score += 18;
    signals.push("marca en dominio no oficial");
  }
  if (host && /(login|secure|seguridad|verify|account|soporte|portal|mail)/i.test(host)) {
    score += 12;
    signals.push("termino sensible en host");
  }
  if (host && (host.includes("xn--") || /[^\x00-\x7F]/.test(host))) {
    score += 25;
    signals.push("IDN/homograph");
  }
  if (host && isIpAddress(host)) {
    score += 24;
    signals.push("host por IP");
  }
  if (/^http:\/\//i.test(urlValue)) {
    score += 12;
    signals.push("sin https");
  }
  if (/(login|signin|password|contrasena|credencial|verify|verificacion|account|cuenta|mfa|token)/i.test(text)) {
    score += 18;
    signals.push("intencion de credenciales");
  }
  if (/<input[^>]+type=["']?password/i.test(htmlValue) || /<form[\s>]/i.test(htmlValue)) {
    score += 22;
    signals.push("formulario/clave");
  }

  const brandMatches = keywords.filter((keyword) => keyword.length > 2 && text.includes(keyword.toLowerCase()));
  if (brandMatches.length) {
    score += 12;
    signals.push("intencion de marca");
  }
  if (brandMatches.length && host && !host.includes(baseLabel)) {
    score += 28;
    signals.push("marca fuera del dominio");
  }

  const credentialIntent = signals.includes("intencion de credenciales") || signals.includes("formulario/clave");
  const brandIntent = signals.includes("intencion de marca") || Boolean(baseLabel && host.includes(baseLabel));
  const target = brandMatches[0] || (brandIntent ? baseLabel : "No determinado");

  if (credentialIntent && brandIntent && host && host !== baseDomain) {
    score += 10;
  }

  const finalScore = clamp(score, 0, 100);
  const verdict =
    finalScore >= 70 ? "Phish probable" : finalScore >= 40 ? "Riesgo medio" : finalScore > 0 ? "Riesgo bajo" : "Sin senales";

  return {
    score: finalScore,
    level: verdict,
    target,
    domain: host || "sin dominio",
    signals: signals.length ? Array.from(new Set(signals)).slice(0, 6) : ["sin senales fuertes"]
  };
}

function renderUrlAnalysis() {
  const analysis = state.urlAnalysis || buildUrlAnalysis();
  const levelClass = analysis.score >= 70 ? "fail" : analysis.score >= 40 ? "" : "pass";
  elements.urlRiskBox.classList.remove("pass", "fail");
  if (levelClass) {
    elements.urlRiskBox.classList.add(levelClass);
  }
  elements.urlRiskBox.innerHTML = `
    <strong>${analysis.score}% - ${escapeHtml(analysis.level)}</strong>
    <span>${escapeHtml(analysis.domain)} | objetivo: ${escapeHtml(analysis.target)}</span>
  `;
}

function loadPhishingList() {
  syncIntelInputs();
  state.threatResults = buildThreatResults();
  saveState();
  renderThreatIntel();
  announce("Lista de inteligencia cargada.");
}

function importPhishingListFile(event) {
  const [file] = event.target.files || [];
  if (!file) return;
  const reader = new FileReader();
  reader.addEventListener("load", () => {
    state.phishingListText = String(reader.result || "").slice(0, 900000);
    state.threatResults = buildThreatResults();
    saveState();
    renderThreatIntel();
    event.target.value = "";
    announce("Archivo de inteligencia importado.");
  });
  reader.readAsText(file);
}

function clearPhishingList() {
  state.phishingListText = "";
  elements.phishingListInput.value = "";
  state.threatResults = buildThreatResults();
  saveState();
  renderThreatIntel();
  announce("Lista de inteligencia limpiada.");
}

function renderPhishingSummary() {
  const entries = getPhishingSet();
  const matches = state.threatResults.filter((item) => item.inBlocklist);
  const analysis = state.urlAnalysis || buildUrlAnalysis();
  const topSignals = matches.slice(0, 3).map((item) => item.domain).join(", ") || "Sin coincidencias exactas";

  elements.phishingLookupSummary.innerHTML = `
    <div class="summary-card">
      <strong>${entries.size.toLocaleString("es-MX")} indicadores cargados</strong><br />
      Compatible con dominios y URLs en texto plano, CSV simple o archivos tipo Phishing.Database.
    </div>
    <div class="summary-card">
      <strong>${matches.length.toLocaleString("es-MX")} coincidencias exactas</strong><br />
      ${escapeHtml(topSignals)}
    </div>
  `;

  const findings = [
    `URL analizada: ${analysis.level} (${analysis.score}%).`,
    `Senales: ${analysis.signals.join(", ")}.`,
    matches.length
      ? "Prioriza bloqueo, revision DNS/correo y solicitud de baja para coincidencias exactas."
      : "Mantener vigilancia periodica y alimentar la lista con indicadores confirmados."
  ];
  elements.intentFindings.innerHTML = findings.map((item) => `<article>${escapeHtml(item)}</article>`).join("");
}

function exportThreatCsv() {
  if (!Array.isArray(state.threatResults) || state.threatResults.length === 0) {
    state.threatResults = buildThreatResults();
  }
  const rows = [
    ["domain", "type", "score", "in_blocklist", "signals"],
    ...state.threatResults.map((item) => [
      item.domain,
      item.type,
      item.score,
      item.inBlocklist ? "yes" : "no",
      item.signals.join("; ")
    ])
  ];
  const csv = rows.map((row) => row.map(csvCell).join(",")).join("\n");
  downloadBlob("dogui-inteligencia-dominios.csv", csv, "text/csv");
  announce("CSV de inteligencia descargado.");
}

function renderBackendApi() {
  elements.apiBaseUrlInput.value = state.apiBaseUrl;
  elements.apiScanLimitInput.value = state.apiScanLimit;
  elements.apiScreenshotToggle.checked = Boolean(state.apiTakeScreenshots);
  elements.ctKeywordsInput.value = state.ctKeywords;
  elements.iocExportFormatSelect.value = state.iocExportFormat;
  elements.clientNameInput.value = state.clientName;
  elements.clientDomainsInput.value = state.clientDomains;
  elements.clientSensitivitySelect.value = state.clientSensitivity;
  elements.monitorIntervalSelect.value = String(state.monitorInterval);
  elements.caseStatusSelect.value = state.caseStatus;
  elements.analystNameInput.value = state.analystName;
  elements.analystCommentsInput.value = state.analystComments;
  elements.requiresTakedownToggle.checked = Boolean(state.requiresTakedown);
  elements.clientNotifiedToggle.checked = Boolean(state.clientNotified);

  const summary = state.backendSummary;
  elements.backendApiSummary.innerHTML = summary
    ? `
      <div class="summary-card">
        <strong>${Number(summary.total || 0).toLocaleString("es-MX")} dominios analizados</strong><br />
        Activos: ${Number(summary.active || 0).toLocaleString("es-MX")} | Phishing confirmado: ${Number(summary.phishing || 0).toLocaleString("es-MX")}
      </div>
      <div class="summary-card">
        <strong>Riesgo:</strong>
        Bajo ${Number(summary.bajo || 0)}, Medio ${Number(summary.medio || 0)}, Alto ${Number(summary.alto || 0)}, Critico ${Number(summary.critico || 0)}
      </div>
    `
    : `
      <div class="summary-card">
        <strong>API opcional lista</strong><br />
        Despliega FastAPI en servidor online y conecta aqui su URL para DNS, HTTP, TLS, screenshot, SQLite y reportes CTI.
      </div>
    `;

  const rows = Array.isArray(state.backendResults) ? state.backendResults.slice(0, 80) : [];
  elements.backendResultsTable.innerHTML = rows.length
    ? rows
        .map((item) => {
          const level = Number(item.risk_score || 0) >= 70 ? "high" : Number(item.risk_score || 0) >= 40 ? "medium" : "low";
          const reportUrl = `${normalizeApiBaseUrl(state.apiBaseUrl)}/report/${encodeURIComponent(item.id)}`;
          return `
            <tr>
              <td>
                <div class="domain-cell">
                  <strong>${escapeHtml(item.dominio_sospechoso || item.domain || "sin dominio")}</strong>
                  <span>${escapeHtml(item.dominio_legitimo || "")}</span>
                </div>
              </td>
              <td>${escapeHtml(item.ip || "sin IP")}</td>
              <td>${escapeHtml(item.http_status || "sin respuesta")}</td>
              <td><span class="risk-badge ${level}">${escapeHtml(item.risk_level || "Bajo")} ${escapeHtml(item.risk_score || 0)}</span></td>
              <td><a href="${escapeHtml(reportUrl)}" target="_blank" rel="noreferrer">Ver CTI</a></td>
            </tr>
          `;
        })
        .join("")
    : `<tr><td colspan="5">Sin resultados del backend. Ejecuta un scan tecnico o carga historico.</td></tr>`;

  const dashboard = state.apiDashboard?.summary;
  elements.phaseTwoSummary.innerHTML = dashboard
    ? `
      <div class="summary-card">
        <strong>Dashboard ejecutivo API</strong><br />
        Total ${Number(dashboard.total || 0)}, activos ${Number(dashboard.active || 0)}, phishing ${Number(dashboard.phishing || 0)}.
      </div>
      <div class="summary-card">
        <strong>Campanas relacionadas:</strong> ${Array.isArray(state.apiCampaigns) ? state.apiCampaigns.length : 0}<br />
        Alertas: ${Array.isArray(state.apiAlerts) ? state.apiAlerts.length : 0}
      </div>
    `
    : `
      <div class="summary-card">
        <strong>Fase 2 lista</strong><br />
        CT logs, reputacion multi-fuente, campanas, alertas, takedown y export CTI/SIEM requieren backend online.
      </div>
    `;

  const ctHits = Array.isArray(state.ctHits) ? state.ctHits.slice(0, 8) : [];
  elements.ctHitsList.innerHTML = ctHits.length
    ? ctHits.map((hit) => `<article>${escapeHtml(hit.domain)} | ${escapeHtml(hit.keyword)} | ${escapeHtml(hit.source || "ct")}</article>`).join("")
    : `<article>Sin hits CT cargados todavia.</article>`;

  const monitor = state.monitorStatus;
  elements.clientMonitorStatusBox.innerHTML = monitor
    ? `<strong>${escapeHtml(monitor.status || "Monitor activo")}</strong><span>${escapeHtml(monitor.note || monitor.monitor_id || "Scheduler registrado.")}</span>`
    : `<strong>Modo cliente listo</strong><span>Define cliente, dominios y monitoreo periodico desde la API.</span>`;

  const phase3 = state.apiPhase3Summary;
  elements.phaseThreeSummary.innerHTML = phase3
    ? `
      <div class="summary-card">
        <strong>Fase 3 activa</strong><br />
        Scanner ${escapeHtml(phase3.scanner_version || "1.3.0")} | Intel Owl: ${phase3.intel_owl_configured ? "configurado" : "pendiente"} | Trustlist: ${Number(phase3.trustlist_total || 0)}
      </div>
      <div class="summary-card">
        <strong>Senales avanzadas</strong><br />
        Kits ${Number(phase3.metrics?.phishing_kits || 0)}, visual alto ${Number(phase3.metrics?.high_visual_similarity || 0)}, email debil ${Number(phase3.metrics?.weak_email_domains || 0)}, falsos positivos ${Number(phase3.metrics?.false_positives || 0)}
      </div>
    `
    : `
      <div class="summary-card">
        <strong>Fase 3 lista</strong><br />
        Intel Owl, trustlists, Tranco, phishing kits, hash visual, SPF/DMARC/MX, revision manual y cadena de custodia.
      </div>
    `;

  const findings = Array.isArray(state.phaseThreeFindings) ? state.phaseThreeFindings.slice(0, 5) : [];
  elements.phaseThreeFindings.innerHTML = findings.length
    ? findings.map((item) => `<article>${escapeHtml(item)}</article>`).join("")
    : `<article>Sin hallazgos fase 3 cargados todavia.</article>`;
}

async function runBackendScan() {
  syncIntelInputs();
  syncBackendInputs();
  const legitDomain = normalizeDomain(state.intelDomain) || inferTargetDomain(state.intelTarget);
  if (!legitDomain) {
    announce("Ingresa un dominio oficial o un objetivo que incluya dominio.");
    return;
  }

  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  const payload = {
    legit_domain: legitDomain,
    keywords: buildUniversalTerms().slice(0, 20),
    tlds: parseTokenList(state.monitoredTlds).map(cleanTld).filter(Boolean).slice(0, 20),
    limit: clamp(Number(state.apiScanLimit) || 8, 1, 50),
    take_screenshots: Boolean(state.apiTakeScreenshots),
    use_urlscan: false
  };

  elements.runBackendScanBtn.disabled = true;
  announce("Ejecutando scan tecnico en backend...");
  try {
    const response = await fetch(`${apiBase}/scan/domain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const data = await response.json();
    state.backendResults = data.results || [];
    state.backendSummary = summarizeBackendResults(state.backendResults);
    saveState();
    renderBackendApi();
    announce(`Scan tecnico completado: ${state.backendResults.length} resultados.`);
  } catch {
    announce("No se pudo conectar con la API FastAPI.");
  } finally {
    elements.runBackendScanBtn.disabled = false;
  }
}

async function loadBackendResults() {
  syncBackendInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  announce("Cargando historico del backend...");
  try {
    const response = await fetch(`${apiBase}/scan/results?limit=100`);
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const data = await response.json();
    state.backendResults = data.results || [];
    state.backendSummary = data.summary || summarizeBackendResults(state.backendResults);
    saveState();
    renderBackendApi();
    announce("Historico CTI cargado.");
  } catch {
    announce("No se pudo cargar historico desde la API.");
  }
}

async function runCtMonitor() {
  syncBackendInputs();
  state.ctKeywords = elements.ctKeywordsInput.value.trim() || state.ctKeywords;
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  announce("Consultando Certificate Transparency...");
  try {
    const response = await fetch(`${apiBase}/ct/monitor`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keywords: parseTokenList(state.ctKeywords), limit: 50 })
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    state.ctHits = data.hits || [];
    saveState();
    renderBackendApi();
    announce(`CT logs: ${state.ctHits.length} dominios detectados.`);
  } catch {
    announce("No se pudo consultar CT logs en la API.");
  }
}

async function loadApiDashboard() {
  syncBackendInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/dashboard/summary`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.apiDashboard = await response.json();
    saveState();
    renderBackendApi();
    announce("Dashboard ejecutivo API cargado.");
  } catch {
    announce("No se pudo cargar dashboard API.");
  }
}

async function loadApiCampaigns() {
  syncBackendInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/campaigns`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    state.apiCampaigns = data.campaigns || [];
    saveState();
    renderBackendApi();
    announce(`Campanas cargadas: ${state.apiCampaigns.length}.`);
  } catch {
    announce("No se pudieron cargar campanas.");
  }
}

async function loadApiAlerts() {
  syncBackendInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/alerts`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    state.apiAlerts = data.alerts || [];
    saveState();
    renderBackendApi();
    announce(`Alertas cargadas: ${state.apiAlerts.length}.`);
  } catch {
    announce("No se pudieron cargar alertas.");
  }
}

async function exportIocs() {
  syncBackendInputs();
  state.iocExportFormat = elements.iocExportFormatSelect.value;
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/ioc/export`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format: state.iocExportFormat, confirmed_only: false, push: false })
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const contentType = response.headers.get("content-type") || "";
    const content = contentType.includes("application/json") ? JSON.stringify(await response.json(), null, 2) : await response.text();
    const extension = state.iocExportFormat === "csv" ? "csv" : "json";
    downloadBlob(`dogui-iocs-${state.iocExportFormat}.${extension}`, content, extension === "csv" ? "text/csv" : "application/json");
    elements.exportStatusBox.innerHTML = `<strong>Export listo</strong><span>Formato ${escapeHtml(state.iocExportFormat)} descargado.</span>`;
    saveState();
    announce("Export CTI/SIEM descargado.");
  } catch {
    announce("No se pudo exportar desde la API.");
  }
}

async function copyLatestTakedown() {
  syncBackendInputs();
  const latest = Array.isArray(state.backendResults) ? state.backendResults[0] : null;
  if (!latest?.id) {
    announce("Carga historico o ejecuta un scan primero.");
    return;
  }
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/takedown/${encodeURIComponent(latest.id)}`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const text = await response.text();
    await navigator.clipboard.writeText(text);
    elements.exportStatusBox.innerHTML = `<strong>Takedown copiado</strong><span>Texto listo para proveedor o CERT.</span>`;
    announce("Paquete de takedown copiado.");
  } catch {
    announce("No se pudo obtener takedown de la API.");
  }
}

async function createClientProfile() {
  syncIntelInputs();
  syncBackendInputs();
  syncClientInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  const domains = parseTokenList(state.clientDomains).map(normalizeDomain).filter(Boolean);
  const payload = {
    name: state.clientName,
    domains,
    brands: [state.intelTarget].filter(Boolean),
    keywords: sortedUnique([...buildUniversalTerms(), ...parseTokenList(state.ctKeywords)]).slice(0, 200),
    official_emails: [],
    sectors: inferSectorsFromTerms(buildUniversalTerms()),
    allowed_domains: domains,
    blocked_domains: [],
    sensitivity_level: state.clientSensitivity,
    monitor_frequency: String(state.monitorInterval),
    logos: []
  };
  try {
    const response = await fetch(`${apiBase}/clients`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    state.clientId = data.id || "";
    state.monitorStatus = { status: "Cliente creado", note: `${data.name || state.clientName} listo para monitoreo.` };
    saveState();
    renderBackendApi();
    announce("Cliente CTI creado.");
  } catch {
    announce("No se pudo crear el cliente en la API.");
  }
}

async function startScheduledMonitor() {
  syncIntelInputs();
  syncBackendInputs();
  syncClientInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  const legitDomain = normalizeDomain(state.intelDomain) || parseTokenList(state.clientDomains).map(normalizeDomain).find(Boolean) || "";
  const payload = {
    client_id: state.clientId || null,
    legit_domain: legitDomain || null,
    keywords: sortedUnique([...buildUniversalTerms(), ...parseTokenList(state.ctKeywords)]).slice(0, 100),
    interval_minutes: clamp(Number(state.monitorInterval) || 60, 15, 10080),
    limit: clamp(Number(state.apiScanLimit) || 8, 1, 50),
    take_screenshots: Boolean(state.apiTakeScreenshots)
  };
  try {
    const response = await fetch(`${apiBase}/monitor/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.monitorStatus = await response.json();
    saveState();
    renderBackendApi();
    announce("Monitor programado iniciado.");
  } catch {
    announce("No se pudo iniciar el monitor programado.");
  }
}

async function updateLatestCaseStatus() {
  syncBackendInputs();
  syncClientInputs();
  const latest = Array.isArray(state.backendResults) ? state.backendResults[0] : null;
  if (!latest?.id) {
    announce("Carga historico o ejecuta un scan primero.");
    return;
  }
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/review/${encodeURIComponent(latest.id)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analyst: state.analystName,
        comments: state.analystComments,
        status: state.caseStatus,
        requires_takedown: Boolean(state.requiresTakedown),
        client_notified: Boolean(state.clientNotified),
        closed_at: ["Falso positivo", "Sitio legitimo", "Dado de baja"].includes(state.caseStatus) ? new Date().toISOString() : null
      })
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.monitorStatus = { status: "Estado actualizado", note: `${latest.dominio_sospechoso}: ${state.caseStatus}` };
    saveState();
    renderBackendApi();
    announce("Estado del hallazgo actualizado.");
  } catch {
    announce("No se pudo actualizar el estado del hallazgo.");
  }
}

async function loadPhaseThreeSummary() {
  syncBackendInputs();
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/phase3/summary`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.apiPhase3Summary = await response.json();
    state.phaseThreeFindings = (state.apiPhase3Summary.recent || []).map((item) => {
      return `${item.dominio_sospechoso} | riesgo ${item.risk_level} ${item.risk_score} | visual ${item.visual_similarity || 0}%`;
    });
    saveState();
    renderBackendApi();
    announce("Resumen fase 3 cargado.");
  } catch {
    announce("No se pudo cargar fase 3 desde la API.");
  }
}

async function enrichLatestIntelOwl() {
  syncBackendInputs();
  const latest = Array.isArray(state.backendResults) ? state.backendResults[0] : null;
  if (!latest?.id) {
    announce("Carga historico o ejecuta un scan primero.");
    return;
  }
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/intel-owl/enrich`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ result_id: latest.id })
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.intelOwlResult = await response.json();
    state.phaseThreeFindings = [
      state.intelOwlResult.configured ? "Intel Owl devolvio enriquecimiento para el ultimo hallazgo." : "Intel Owl pendiente de configurar en variables de entorno.",
      ...state.phaseThreeFindings
    ].slice(0, 8);
    saveState();
    renderBackendApi();
    announce("Intel Owl procesado.");
  } catch {
    announce("No se pudo consultar Intel Owl.");
  }
}

async function analyzeEmailSecurity() {
  syncIntelInputs();
  syncBackendInputs();
  const latest = Array.isArray(state.backendResults) ? state.backendResults[0] : null;
  const domain = latest?.dominio_sospechoso || normalizeDomain(state.intelDomain);
  if (!domain) {
    announce("Necesito un dominio para revisar SPF/DMARC/MX.");
    return;
  }
  const apiBase = normalizeApiBaseUrl(state.apiBaseUrl);
  try {
    const response = await fetch(`${apiBase}/email-security?domain=${encodeURIComponent(domain)}&legit_domain=${encodeURIComponent(state.intelDomain || "")}`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.emailSecurity = await response.json();
    state.phaseThreeFindings = [
      `${domain} | MX ${state.emailSecurity.mx_records?.length || 0} | SPF ${state.emailSecurity.spf?.length || 0} | DMARC ${state.emailSecurity.dmarc?.length || 0} | ${state.emailSecurity.status}`,
      ...state.phaseThreeFindings
    ].slice(0, 8);
    saveState();
    renderBackendApi();
    announce("Email security revisado.");
  } catch {
    announce("No se pudo revisar SPF/DMARC/MX.");
  }
}

function syncBackendInputs() {
  state.apiBaseUrl = normalizeApiBaseUrl(elements.apiBaseUrlInput.value || defaultState.apiBaseUrl);
  state.apiScanLimit = clamp(Number(elements.apiScanLimitInput.value) || defaultState.apiScanLimit, 1, 50);
  state.apiTakeScreenshots = Boolean(elements.apiScreenshotToggle.checked);
  state.ctKeywords = elements.ctKeywordsInput.value.trim() || state.ctKeywords;
  state.iocExportFormat = elements.iocExportFormatSelect.value || state.iocExportFormat;
}

function syncClientInputs() {
  state.clientName = elements.clientNameInput.value.trim() || defaultState.clientName;
  state.clientDomains = elements.clientDomainsInput.value.trim() || state.intelDomain || defaultState.clientDomains;
  state.clientSensitivity = elements.clientSensitivitySelect.value || defaultState.clientSensitivity;
  state.monitorInterval = clamp(Number(elements.monitorIntervalSelect.value) || defaultState.monitorInterval, 15, 10080);
  state.caseStatus = elements.caseStatusSelect.value || defaultState.caseStatus;
  state.analystName = elements.analystNameInput.value.trim().slice(0, 120);
  state.analystComments = elements.analystCommentsInput.value.trim().slice(0, 4000);
  state.requiresTakedown = Boolean(elements.requiresTakedownToggle.checked);
  state.clientNotified = Boolean(elements.clientNotifiedToggle.checked);
}

function sortedUnique(values) {
  return [...new Set(values.map((value) => String(value || "").trim().toLowerCase()).filter(Boolean))].sort();
}

function inferSectorsFromTerms(terms) {
  const text = terms.join(" ").toLowerCase();
  const sectors = [];
  if (/\b(ine|curp|rfc|bienestar|sat|cfe|imss|issste|sep|gobierno|tramite|beca|pension)\b/.test(text)) sectors.push("gobierno");
  if (/\b(banco|tarjeta|token|cuenta|transferencia|bbva|banorte|santander)\b/.test(text)) sectors.push("financiero");
  if (/\b(promocion|descuento|premio|cupon|envio|rastreo|tienda)\b/.test(text)) sectors.push("retail");
  return sectors.length ? sectors : ["general"];
}

function normalizeApiBaseUrl(value) {
  return String(value || defaultState.apiBaseUrl).trim().replace(/\/+$/, "");
}

function summarizeBackendResults(results) {
  const summary = { total: results.length, active: 0, phishing: 0, bajo: 0, medio: 0, alto: 0, critico: 0 };
  results.forEach((item) => {
    summary.active += Number(Number(item.active || 0) === 1 || Number(item.http_status || 0) === 200 ? 1 : 0);
    summary.phishing += Number(item.phishing_feed_match || 0);
    const level = String(item.risk_level || "Bajo").toLowerCase();
    if (level === "critico") summary.critico += 1;
    else if (level === "alto") summary.alto += 1;
    else if (level === "medio") summary.medio += 1;
    else summary.bajo += 1;
  });
  return summary;
}

function getPhishingSet() {
  const set = new Set();
  String(state.phishingListText || "")
    .split(/\r?\n|,|;/)
    .map((line) => line.trim())
    .filter(Boolean)
    .forEach((line) => {
      const domain = normalizeDomain(line);
      if (domain) {
        set.add(domain);
      }
    });
  return set;
}

function normalizeDomain(value) {
  const initial = String(value || "")
    .trim()
    .toLowerCase()
    .replace(/^\|\|/, "");
  const raw = initial.includes("://") ? initial : initial.replace(/[\^/].*$/, "");
  if (!raw) return "";

  try {
    const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
    return url.hostname.replace(/^www\./, "").replace(/\.$/, "");
  } catch {
    const match = raw.match(/(?:[a-z0-9-]+\.)+[a-z]{2,63}/i);
    return match ? match[0].replace(/^www\./, "").toLowerCase() : "";
  }
}

function parseTokenList(value) {
  return String(value || "")
    .split(/\r?\n|,|;/)
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function cleanTld(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/^\./, "")
    .replace(/[^a-z0-9-]/g, "");
}

function getBaseLabel(domain) {
  return String(domain || "").split(".")[0] || "";
}

function getTld(domain) {
  const parts = String(domain || "").split(".");
  return parts.length > 1 ? parts[parts.length - 1] : "";
}

function sanitizeDomainLabel(value) {
  return String(value || "")
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-{2,}/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 63);
}

function levenshtein(a, b) {
  const left = String(a || "");
  const right = String(b || "");
  const matrix = Array.from({ length: left.length + 1 }, (_, index) => [index]);

  for (let index = 1; index <= right.length; index += 1) {
    matrix[0][index] = index;
  }

  for (let row = 1; row <= left.length; row += 1) {
    for (let column = 1; column <= right.length; column += 1) {
      const cost = left[row - 1] === right[column - 1] ? 0 : 1;
      matrix[row][column] = Math.min(
        matrix[row - 1][column] + 1,
        matrix[row][column - 1] + 1,
        matrix[row - 1][column - 1] + cost
      );
    }
  }

  return matrix[left.length][right.length];
}

function shannonEntropy(value) {
  const text = String(value || "");
  if (!text) return 0;
  const counts = {};
  [...text].forEach((character) => {
    counts[character] = (counts[character] || 0) + 1;
  });
  return Object.values(counts).reduce((entropy, count) => {
    const probability = count / text.length;
    return entropy - probability * Math.log2(probability);
  }, 0);
}

function isIpAddress(value) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(String(value || ""));
}

function csvCell(value) {
  return `"${String(value ?? "").replace(/"/g, '""')}"`;
}

function syncFormState() {
  state.company = elements.companyInput.value.trim() || "Empresa Demo";
  state.employee = elements.employeeInput.value.trim() || "Nombre del empleado";
  state.area = elements.areaSelect.value;
  state.courseId = elements.courseSelect.value;
  state.employees = clamp(Number(elements.employeesInput.value) || 1, 1, 5000);
  state.trained = clamp(state.trained, 0, state.employees);
  state.approved = clamp(state.approved, 0, state.trained);
  elements.employeesInput.value = state.employees;
  saveState();
  renderTraining();
  renderCertificate();
  renderOverview();
  renderReport();
}

function selectPlan(planId) {
  if (!plans[planId]) return;
  state.selectedPlan = planId;
  state.answers = {};
  state.score = null;
  state.passed = false;
  state.completed = false;
  renderCourseSelect();
  saveState();
  renderPlanSelect();
  renderPlans();
  renderCourses();
  renderTraining();
  renderSimulation();
  renderReport();
  renderCertificate();
  announce(`Plan ${plans[planId].shortName} activo.`);
}

function gradeQuiz() {
  const answered = Object.keys(state.answers).length;
  if (answered < questions.length) {
    elements.scoreBox.classList.remove("pass", "fail");
    elements.scoreBox.innerHTML = `
      <strong>Evaluacion incompleta</strong>
      <span>Responde las ${questions.length} preguntas antes de calificar.</span>
    `;
    announce("Faltan respuestas para calificar.");
    return;
  }

  const correct = questions.reduce((total, question, index) => {
    return total + (state.answers[index] === question.correct ? 1 : 0);
  }, 0);

  state.score = Math.round((correct / questions.length) * 100);
  state.passed = state.score >= 80;
  state.completed = true;
  if (state.passed) {
    state.trained = clamp(Math.max(state.trained, Math.round(state.employees * 0.86)), 1, state.employees);
    state.approved = clamp(Math.max(state.approved, Math.round(state.trained * 0.91)), 0, state.trained);
  }
  saveState();
  renderTraining();
  renderOverview();
  renderReport();
  announce(state.passed ? "Evaluacion aprobada. Reconocimiento disponible." : "Evaluacion calificada. Requiere refuerzo.");
}

function runSimulation() {
  if (state.selectedPlan !== "enterprise") return;
  const selected = campaigns.find((campaign) => campaign.id === state.campaignId);
  const variation = () => Math.floor(Math.random() * 9) - 4;
  state.simulation = {
    opened: clamp(selected.base.opened + variation(), 10, 75),
    clicked: clamp(selected.base.clicked + variation(), 2, 42),
    reported: clamp(selected.base.reported + variation(), 4, 58),
    submitted: clamp(selected.base.submitted + Math.floor(Math.random() * 5) - 2, 0, 18),
    riskArea: selected.riskArea
  };
  saveState();
  renderSimulation();
  renderReport();
  announce("Simulacion ejecutada con nuevas metricas.");
}

function resetDemo() {
  state = cloneState(defaultState);
  localStorage.removeItem(STORAGE_KEY);
  renderAll();
  announce("Demo reiniciada.");
}

function getAvailableCourses() {
  return getAvailableCoursesForPlan(state.selectedPlan);
}

function getSelectedCourse() {
  return courses.find((course) => course.id === state.courseId) || getAvailableCourses()[0];
}

function getFolio() {
  const compactName = `${state.employee}-${state.company}-${state.courseId}`
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "")
    .slice(0, 10);
  return `DOGUI-${compactName || "AWARE"}-${state.score || "000"}`;
}

function downloadCertificatePdf() {
  if (!state.passed) return;
  const course = getSelectedCourse();
  const lines = [
    { text: "DOGUI Awareness", x: 72, y: 690, size: 24, font: "F2" },
    { text: "Reconocimiento de participacion", x: 72, y: 645, size: 28, font: "F2" },
    { text: "Se otorga a:", x: 72, y: 590, size: 14, font: "F1" },
    { text: state.employee, x: 72, y: 555, size: 24, font: "F2" },
    { text: "Por completar satisfactoriamente el curso:", x: 72, y: 505, size: 14, font: "F1" },
    { text: course.title, x: 72, y: 475, size: 18, font: "F2" },
    { text: `Empresa: ${state.company}`, x: 72, y: 420, size: 13, font: "F1" },
    { text: `Plan: ${plans[state.selectedPlan].name}`, x: 72, y: 398, size: 13, font: "F1" },
    { text: `Calificacion: ${state.score}%`, x: 72, y: 376, size: 13, font: "F1" },
    { text: `Folio: ${getFolio()}`, x: 72, y: 354, size: 13, font: "F1" },
    { text: `Fecha: ${new Date().toLocaleDateString("es-MX")}`, x: 72, y: 332, size: 13, font: "F1" },
    { text: "DOGUI Awareness | Concientizacion en ciberseguridad", x: 72, y: 120, size: 12, font: "F2" }
  ];
  downloadPdf("dogui-awareness-reconocimiento.pdf", buildPdf(lines, "certificate"));
  announce("Reconocimiento PDF descargado.");
}

function downloadReportPdf() {
  const trainedPct = percentage(state.trained, state.employees);
  const approvalPct = percentage(state.approved, Math.max(state.trained, 1));
  const threatResults = Array.isArray(state.threatResults) ? state.threatResults : [];
  const highThreats = threatResults.filter((item) => item.score >= 70).length;
  const listedThreats = threatResults.filter((item) => item.inBlocklist).length;
  const lines = [
    { text: "DOGUI Awareness", x: 72, y: 700, size: 24, font: "F2" },
    { text: "Reporte ejecutivo mensual", x: 72, y: 660, size: 24, font: "F2" },
    { text: `Empresa: ${state.company}`, x: 72, y: 608, size: 13, font: "F1" },
    { text: `Plan activo: ${plans[state.selectedPlan].name}`, x: 72, y: 586, size: 13, font: "F1" },
    { text: `Empleados registrados: ${state.employees}`, x: 72, y: 552, size: 13, font: "F1" },
    { text: `Personal capacitado: ${trainedPct}%`, x: 72, y: 530, size: 13, font: "F1" },
    { text: `Aprobacion: ${approvalPct}%`, x: 72, y: 508, size: 13, font: "F1" },
    { text: `Curso activo: ${getSelectedCourse().title}`, x: 72, y: 474, size: 13, font: "F1" },
    { text: `Area con mayor riesgo: ${state.simulation.riskArea}`, x: 72, y: 452, size: 13, font: "F1" },
    { text: `Phishing simulado - apertura ${state.simulation.opened}%, clic ${state.simulation.clicked}%, reporte ${state.simulation.reported}%`, x: 72, y: 430, size: 12, font: "F1" },
    { text: `Inteligencia dominios - variantes ${threatResults.length}, alto riesgo ${highThreats}, en lista ${listedThreats}`, x: 72, y: 408, size: 12, font: "F1" },
    { text: "Recomendaciones:", x: 72, y: 360, size: 15, font: "F2" },
    ...plans[state.selectedPlan].recommendations.map((item, index) => ({
      text: `${index + 1}. ${item}`,
      x: 88,
      y: 332 - index * 24,
      size: 12,
      font: "F1"
    }))
  ];
  downloadPdf("dogui-awareness-reporte-mensual.pdf", buildPdf(lines, "report"));
  announce("Reporte PDF descargado.");
}

async function copyReportSummary() {
  const reportText = buildReportText();

  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(reportText);
    } else {
      copyTextFallback(reportText);
    }
    announce("Resumen copiado al portapapeles.");
  } catch {
    try {
      copyTextFallback(reportText);
      announce("Resumen copiado con metodo alterno.");
    } catch {
      announce("El navegador bloqueo el copiado automatico.");
    }
  }
}

function exportData() {
  const payload = {
    version: STATE_VERSION,
    exportedAt: new Date().toISOString(),
    state: normalizeState(state)
  };
  downloadBlob("dogui-awareness-datos.json", JSON.stringify(payload, null, 2), "application/json");
  announce("Datos exportados en JSON.");
}

function importData(event) {
  const [file] = event.target.files || [];
  if (!file) return;

  const reader = new FileReader();
  reader.addEventListener("load", () => {
    try {
      const parsed = JSON.parse(String(reader.result || "{}"));
      state = normalizeState(parsed.state || parsed);
      saveState();
      renderAll();
      announce("Datos importados correctamente.");
    } catch {
      announce("No se pudo importar el archivo JSON.");
    } finally {
      event.target.value = "";
    }
  });
  reader.readAsText(file);
}

function buildReportText() {
  const trainedPct = percentage(state.trained, state.employees);
  const approvalPct = percentage(state.approved, Math.max(state.trained, 1));
  const plan = plans[state.selectedPlan];
  const threatResults = Array.isArray(state.threatResults) ? state.threatResults : [];
  const highThreats = threatResults.filter((item) => item.score >= 70).length;
  const listedThreats = threatResults.filter((item) => item.inBlocklist).length;

  return [
    "DOGUI Awareness - Reporte ejecutivo mensual",
    `Empresa: ${state.company}`,
    `Plan activo: ${plan.name}`,
    `Empleados registrados: ${state.employees}`,
    `Personal capacitado: ${trainedPct}%`,
    `Aprobacion: ${approvalPct}%`,
    `Curso activo: ${getSelectedCourse().title}`,
    `Area con mayor riesgo: ${state.simulation.riskArea}`,
    `Phishing simulado: apertura ${state.simulation.opened}%, clic ${state.simulation.clicked}%, reporte ${state.simulation.reported}%, datos ${state.simulation.submitted}%`,
    `Inteligencia de dominios: ${threatResults.length} variantes, ${highThreats} alto riesgo, ${listedThreats} en listas cargadas`,
    "Recomendaciones:",
    ...plan.recommendations.map((item, index) => `${index + 1}. ${item}`)
  ].join("\n");
}

function copyTextFallback(text) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px";
  textarea.style.top = "0";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  const copied = document.execCommand("copy");
  textarea.remove();
  if (!copied) {
    throw new Error("Copy command was blocked.");
  }
}

function buildPdf(lines, variant) {
  const borderColor = variant === "certificate" ? "0.03 0.45 0.40" : "0.15 0.19 0.18";
  const fillColor = variant === "certificate" ? "0.93 0.98 0.96" : "0.96 0.97 0.96";
  const content = [
    `${fillColor} rg 0 0 612 792 re f\n`,
    `${borderColor} RG 2 w 42 42 528 708 re S\n`,
    `0.65 0.78 0.26 rg 72 728 110 8 re f\n`,
    `0.95 0.65 0.21 rg 72 714 70 8 re f\n`,
    ...lines.map((line) => pdfText(line.text, line.x, line.y, line.size, line.font)),
    `0.03 0.45 0.40 rg 448 104 70 70 re f\n`,
    `1 1 1 rg 456 112 14 14 re f 484 112 14 14 re f 502 130 10 10 re f 456 148 18 18 re f 486 152 18 18 re f\n`,
    pdfText("Validacion", 444, 88, 10, "F2")
  ].join("");

  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 4 0 R >>\nendobj\n",
    `4 0 obj\n<< /Length ${content.length} >>\nstream\n${content}\nendstream\nendobj\n`,
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
  ];

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  objects.forEach((object) => {
    offsets.push(pdf.length);
    pdf += object;
  });

  const xrefPosition = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  offsets.slice(1).forEach((offset) => {
    pdf += `${String(offset).padStart(10, "0")} 00000 n \n`;
  });
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPosition}\n%%EOF`;
  return pdf;
}

function pdfText(text, x, y, size, font) {
  return `0.07 0.13 0.12 rg BT /${font} ${size} Tf ${x} ${y} Td (${escapePdfText(text)}) Tj ET\n`;
}

function escapePdfText(value) {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)")
    .slice(0, 92);
}

function downloadPdf(filename, pdfTextValue) {
  downloadBlob(filename, pdfTextValue, "application/pdf");
}

function downloadBlob(filename, content, type) {
  const blob = new Blob([content], { type });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function announce(message) {
  if (!elements.appStatus) return;
  window.clearTimeout(statusTimer);
  elements.appStatus.textContent = message;
  elements.appStatus.classList.add("is-visible");
  statusTimer = window.setTimeout(() => {
    elements.appStatus.classList.remove("is-visible");
  }, 3600);
}

function loadState() {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    const parsed = stored ? JSON.parse(stored) : {};
    return normalizeState(parsed);
  } catch {
    return cloneState(defaultState);
  }
}

function saveState() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...state, version: STATE_VERSION }));
}

function normalizeState(value) {
  const incoming = isPlainObject(value) ? value : {};
  const next = {
    ...cloneState(defaultState),
    ...incoming
  };

  if (!plans[next.selectedPlan]) {
    next.selectedPlan = defaultState.selectedPlan;
  }

  if (!AUDIENCES.includes(next.activeAudience)) {
    next.activeAudience = defaultState.activeAudience;
  }

  if (!areas[next.area]) {
    next.area = defaultState.area;
  }

  next.company = String(next.company || defaultState.company).slice(0, 80);
  next.employee = String(next.employee || defaultState.employee).slice(0, 80);
  next.employees = clamp(toNumber(next.employees, defaultState.employees), 1, 5000);
  next.trained = clamp(toNumber(next.trained, defaultState.trained), 0, next.employees);
  next.approved = clamp(toNumber(next.approved, defaultState.approved), 0, next.trained);
  next.completed = Boolean(next.completed);
  next.answers = isPlainObject(next.answers) ? next.answers : {};

  Object.keys(next.answers).forEach((key) => {
    const questionIndex = Number(key);
    const answerIndex = Number(next.answers[key]);
    if (
      !Number.isInteger(questionIndex) ||
      !questions[questionIndex] ||
      !Number.isInteger(answerIndex) ||
      !questions[questionIndex].options[answerIndex]
    ) {
      delete next.answers[key];
      return;
    }
    next.answers[key] = answerIndex;
  });

  next.score = next.score === null ? null : clamp(toNumber(next.score, 0), 0, 100);
  next.passed = Boolean(next.passed && next.score >= 80);

  const availableCourses = getAvailableCoursesForPlan(next.selectedPlan);
  if (!availableCourses.some((course) => course.id === next.courseId)) {
    next.courseId = availableCourses[0].id;
  }

  if (!campaigns.some((campaign) => campaign.id === next.campaignId)) {
    next.campaignId = defaultState.campaignId;
  }

  const selectedCampaign = campaigns.find((campaign) => campaign.id === next.campaignId);
  const simulation = isPlainObject(next.simulation) ? next.simulation : {};
  next.simulation = {
    opened: clamp(toNumber(simulation.opened, selectedCampaign.base.opened), 0, 100),
    clicked: clamp(toNumber(simulation.clicked, selectedCampaign.base.clicked), 0, 100),
    reported: clamp(toNumber(simulation.reported, selectedCampaign.base.reported), 0, 100),
    submitted: clamp(toNumber(simulation.submitted, selectedCampaign.base.submitted), 0, 100),
    riskArea: String(simulation.riskArea || selectedCampaign.riskArea).slice(0, 80)
  };

  next.intelTarget = String(next.intelTarget || defaultState.intelTarget).slice(0, 180);
  next.intelTargetType = TARGET_TYPES.includes(next.intelTargetType) ? next.intelTargetType : defaultState.intelTargetType;
  next.intelDomain = normalizeDomain(next.intelDomain || "");
  next.brandKeywords = String(next.brandKeywords || defaultState.brandKeywords).slice(0, 600);
  next.monitoredTlds = String(next.monitoredTlds || defaultState.monitoredTlds).slice(0, 240);
  next.phishingListText = String(next.phishingListText || "").slice(0, 900000);
  next.urlAnalysisInput = String(next.urlAnalysisInput || defaultState.urlAnalysisInput).slice(0, 600);
  next.htmlAnalysisInput = String(next.htmlAnalysisInput || defaultState.htmlAnalysisInput).slice(0, 20000);
  next.urlAnalysis = isPlainObject(next.urlAnalysis) ? next.urlAnalysis : null;
  next.apiBaseUrl = normalizeApiBaseUrl(next.apiBaseUrl || defaultState.apiBaseUrl);
  next.apiScanLimit = clamp(toNumber(next.apiScanLimit, defaultState.apiScanLimit), 1, 50);
  next.apiTakeScreenshots = Boolean(next.apiTakeScreenshots);
  next.backendSummary = isPlainObject(next.backendSummary) ? next.backendSummary : null;
  next.ctKeywords = String(next.ctKeywords || defaultState.ctKeywords).slice(0, 800);
  next.ctHits = Array.isArray(next.ctHits)
    ? next.ctHits
        .filter((item) => isPlainObject(item))
        .slice(0, 300)
        .map((item) => ({
          domain: String(item.domain || "").slice(0, 253),
          keyword: String(item.keyword || "").slice(0, 120),
          source: String(item.source || "ct").slice(0, 80),
          not_before: String(item.not_before || "").slice(0, 80)
        }))
    : [];
  next.apiDashboard = isPlainObject(next.apiDashboard) ? next.apiDashboard : null;
  next.apiCampaigns = Array.isArray(next.apiCampaigns) ? next.apiCampaigns.filter(isPlainObject).slice(0, 200) : [];
  next.apiAlerts = Array.isArray(next.apiAlerts) ? next.apiAlerts.filter(isPlainObject).slice(0, 200) : [];
  next.iocExportFormat = ["csv", "json", "stix", "misp", "opencti", "elastic", "sentinel", "wazuh"].includes(next.iocExportFormat)
    ? next.iocExportFormat
    : defaultState.iocExportFormat;
  next.clientId = String(next.clientId || "").slice(0, 120);
  next.clientName = String(next.clientName || defaultState.clientName).slice(0, 180);
  next.clientDomains = String(next.clientDomains || defaultState.clientDomains).slice(0, 1200);
  next.clientSensitivity = ["critico", "alto", "normal", "basico"].includes(next.clientSensitivity) ? next.clientSensitivity : defaultState.clientSensitivity;
  next.monitorInterval = clamp(toNumber(next.monitorInterval, defaultState.monitorInterval), 15, 10080);
  next.monitorStatus = isPlainObject(next.monitorStatus) ? next.monitorStatus : null;
  next.caseStatus = [
    "Confirmado phishing",
    "Sospechoso",
    "Falso positivo",
    "Pendiente de analisis",
    "Sitio legitimo",
    "Reportado",
    "En takedown",
    "Dado de baja",
    "Reaparecio"
  ].includes(next.caseStatus)
    ? next.caseStatus
    : defaultState.caseStatus;
  next.analystName = String(next.analystName || "").slice(0, 120);
  next.analystComments = String(next.analystComments || "").slice(0, 4000);
  next.requiresTakedown = Boolean(next.requiresTakedown);
  next.clientNotified = Boolean(next.clientNotified);
  next.apiPhase3Summary = isPlainObject(next.apiPhase3Summary) ? next.apiPhase3Summary : null;
  next.phaseThreeFindings = Array.isArray(next.phaseThreeFindings) ? next.phaseThreeFindings.map((item) => String(item).slice(0, 500)).slice(0, 20) : [];
  next.emailSecurity = isPlainObject(next.emailSecurity) ? next.emailSecurity : null;
  next.intelOwlResult = isPlainObject(next.intelOwlResult) ? next.intelOwlResult : null;
  next.backendResults = Array.isArray(next.backendResults)
    ? next.backendResults
        .filter((item) => isPlainObject(item))
        .slice(0, 300)
        .map((item) => ({
          id: String(item.id || ""),
          dominio_legitimo: String(item.dominio_legitimo || "").slice(0, 253),
          dominio_sospechoso: String(item.dominio_sospechoso || item.domain || "").slice(0, 253),
          ip: String(item.ip || "").slice(0, 80),
          http_status: item.http_status === null ? null : toNumber(item.http_status, 0),
          active: toNumber(item.active, 0),
          phishing_feed_match: toNumber(item.phishing_feed_match, 0),
          risk_score: clamp(toNumber(item.risk_score, 0), 0, 100),
          risk_level: String(item.risk_level || "Bajo").slice(0, 20),
          fecha_analisis: String(item.fecha_analisis || "").slice(0, 80)
        }))
    : [];
  next.threatResults = Array.isArray(next.threatResults)
    ? next.threatResults
        .filter((item) => isPlainObject(item) && normalizeDomain(item.domain))
        .slice(0, 1200)
        .map((item) => ({
          domain: normalizeDomain(item.domain),
          root: String(item.root || getBaseLabel(item.domain)).slice(0, 80),
          type: String(item.type || "sin tipo").slice(0, 120),
          score: clamp(toNumber(item.score, 0), 0, 100),
          signals: Array.isArray(item.signals) ? item.signals.map((signal) => String(signal).slice(0, 60)).slice(0, 6) : [],
          inBlocklist: Boolean(item.inBlocklist)
        }))
    : [];

  return next;
}

function getAvailableCoursesForPlan(planId) {
  return courses.filter((course) => course.plans.includes(planId));
}

function cloneState(value) {
  if (typeof structuredClone === "function") {
    return structuredClone(value);
  }
  return JSON.parse(JSON.stringify(value));
}

function isPlainObject(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function toNumber(value, fallback) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function percentage(value, total) {
  return Math.round((Number(value) / Math.max(Number(total), 1)) * 100);
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function renderIcons() {
  if (window.lucide?.createIcons) {
    window.lucide.createIcons();
  }
}
