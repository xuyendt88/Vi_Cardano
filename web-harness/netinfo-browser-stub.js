const defaultState = {
  type: 'none',
  isConnected: false,
  isInternetReachable: false,
  details: null,
};

const NetInfo = {
  configure() {},
  fetch: () => Promise.resolve(defaultState),
  refresh: () => Promise.resolve(defaultState),
  useNetInfo: () => defaultState,
  addEventListener: () => () => {},
};

export default NetInfo;