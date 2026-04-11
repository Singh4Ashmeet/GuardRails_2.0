import { configureStore, createSlice } from "@reduxjs/toolkit";

const alertsSlice = createSlice({
  name: "alerts",
  initialState: {
    items: [],
    loading: false,
    error: null,
    filter: {
      status: "ALL",
      minRisk: 0
    },
    sort: "score_desc",
    selected: null
  },
  reducers: {
    setAlerts(state, action) {
      state.items = action.payload;
    },
    addAlert(state, action) {
      const existing = state.items.find((item) => item.audit_id === action.payload.audit_id);
      if (existing) {
        Object.assign(existing, action.payload);
        return;
      }
      state.items.unshift(action.payload);
    },
    setAlertFilter(state, action) {
      state.filter = { ...state.filter, ...action.payload };
    },
    setAlertSort(state, action) {
      state.sort = action.payload;
    },
    selectAlert(state, action) {
      state.selected = action.payload;
    }
  }
});

const analystSlice = createSlice({
  name: "analyst",
  initialState: {
    currentUser: null,
    assignedConversations: [],
    decisions: [],
    queueLoading: false
  },
  reducers: {
    setCurrentUser(state, action) {
      state.currentUser = action.payload;
    },
    setAssignedConversations(state, action) {
      state.assignedConversations = action.payload;
    },
    addDecision(state, action) {
      state.decisions.unshift(action.payload);
    }
  }
});

const metricsSlice = createSlice({
  name: "metrics",
  initialState: {
    pass_count: 0,
    escalate_count: 0,
    block_count: 0,
    latency: {},
    chart_data: [],
    dashboard: {}
  },
  reducers: {
    setMetrics(state, action) {
      return { ...state, ...action.payload };
    }
  }
});

const adminSlice = createSlice({
  name: "admin",
  initialState: {
    users: [],
    system_status: {},
    rulesYaml: ""
  },
  reducers: {
    setUsers(state, action) {
      state.users = action.payload;
    },
    setSystemStatus(state, action) {
      state.system_status = action.payload;
    },
    setRulesYaml(state, action) {
      state.rulesYaml = action.payload;
    }
  }
});

const uiSlice = createSlice({
  name: "ui",
  initialState: {
    theme: "dark",
    modal_state: null,
    sidebar_collapsed: false
  },
  reducers: {
    toggleTheme(state) {
      state.theme = state.theme === "dark" ? "light" : "dark";
    },
    setTheme(state, action) {
      state.theme = action.payload;
    },
    setModalState(state, action) {
      state.modal_state = action.payload;
    },
    setSidebarCollapsed(state, action) {
      state.sidebar_collapsed = action.payload;
    }
  }
});

export const { setAlerts, addAlert, setAlertFilter, setAlertSort, selectAlert } =
  alertsSlice.actions;
export const { setCurrentUser, setAssignedConversations, addDecision } = analystSlice.actions;
export const { setMetrics } = metricsSlice.actions;
export const { setUsers, setSystemStatus, setRulesYaml } = adminSlice.actions;
export const { toggleTheme, setTheme, setModalState, setSidebarCollapsed } = uiSlice.actions;

const store = configureStore({
  reducer: {
    alerts: alertsSlice.reducer,
    analyst: analystSlice.reducer,
    metrics: metricsSlice.reducer,
    admin: adminSlice.reducer,
    ui: uiSlice.reducer
  }
});

export default store;
