import React from 'react';

export const StyleSheet = {
  create<T extends Record<string, Record<string, unknown>>>(styles: T): T {
    return styles;
  },
};

const PX_NUMBER_KEYS = new Set([
  'gap',
  'padding',
  'paddingTop',
  'paddingBottom',
  'paddingLeft',
  'paddingRight',
  'marginTop',
  'marginBottom',
  'marginLeft',
  'marginRight',
  'borderRadius',
  'borderWidth',
  'borderTopWidth',
  'borderBottomWidth',
  'fontSize',
  'lineHeight',
  'letterSpacing',
  'minHeight',
  'maxWidth',
  'width',
  'height',
]);

function flattenStyle(style: unknown): React.CSSProperties {
  if (!style) return {};
  if (Array.isArray(style)) {
    return Object.assign({}, ...style.map(flattenStyle));
  }
  if (typeof style === 'object') {
    const s = style as Record<string, unknown>;
    const out: React.CSSProperties = {};
    for (const [k, v] of Object.entries(s)) {
      if (v === undefined || v === null) continue;
      if (k === 'paddingVertical') {
        out.paddingTop = typeof v === 'number' ? `${v}px` : (v as string);
        out.paddingBottom = typeof v === 'number' ? `${v}px` : (v as string);
      } else if (k === 'paddingHorizontal') {
        out.paddingLeft = typeof v === 'number' ? `${v}px` : (v as string);
        out.paddingRight = typeof v === 'number' ? `${v}px` : (v as string);
      } else if (k === 'marginVertical') {
        out.marginTop = typeof v === 'number' ? `${v}px` : (v as string);
        out.marginBottom = typeof v === 'number' ? `${v}px` : (v as string);
      } else if (k === 'marginHorizontal') {
        out.marginLeft = typeof v === 'number' ? `${v}px` : (v as string);
        out.marginRight = typeof v === 'number' ? `${v}px` : (v as string);
      } else if (PX_NUMBER_KEYS.has(k)) {
        (out as Record<string, unknown>)[k] = typeof v === 'number' ? `${v}px` : v;
      } else {
        (out as Record<string, unknown>)[k] = v;
      }
    }
    if (!out.display) {
      out.display = 'flex';
      if (!out.flexDirection) out.flexDirection = 'column';
    }
    return out;
  }
  return {};
}

export const View: React.FC<{
  style?: unknown;
  children?: React.ReactNode;
}> = ({ style, children }) => (
  <div style={{ boxSizing: 'border-box', ...flattenStyle(style) }}>{children}</div>
);

export const SafeAreaView: React.FC<{
  style?: unknown;
  children?: React.ReactNode;
}> = ({ style, children }) => (
  <div style={{ boxSizing: 'border-box', minHeight: '100%', ...flattenStyle(style) }}>
    {children}
  </div>
);

export const ScrollView: React.FC<{
  style?: unknown;
  contentContainerStyle?: unknown;
  children?: React.ReactNode;
}> = ({ style, contentContainerStyle, children }) => (
  <div style={{ overflowY: 'auto', boxSizing: 'border-box', ...flattenStyle(style) }}>
    <div style={{ boxSizing: 'border-box', ...flattenStyle(contentContainerStyle) }}>
      {children}
    </div>
  </div>
);

export const Modal: React.FC<{
  visible?: boolean;
  animationType?: string;
  transparent?: boolean;
  statusBarTranslucent?: boolean;
  onRequestClose?: () => void;
  children?: React.ReactNode;
}> = ({ visible, transparent, children }) => {
  if (!visible) return null;
  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 9999,
        display: 'flex',
        flexDirection: 'column',
        backgroundColor: transparent ? 'rgba(2, 6, 23, 0.85)' : '#020617',
        overflowY: 'auto',
      }}
    >
      {children}
    </div>
  );
};

export const Text: React.FC<{
  style?: unknown;
  selectable?: boolean;
  children?: React.ReactNode;
}> = ({ style, selectable, children }) => (
  <span
    style={{
      whiteSpace: 'pre-wrap',
      userSelect: selectable ? 'text' : 'auto',
      ...flattenStyle(style),
    }}
  >
    {children}
  </span>
);

export const TextInput: React.FC<{
  style?: unknown;
  value?: string;
  onChangeText?: (text: string) => void;
  placeholder?: string;
  placeholderTextColor?: string;
  multiline?: boolean;
  secureTextEntry?: boolean;
  autoCapitalize?: string;
  keyboardType?: string;
  autoCorrect?: boolean;
  spellCheck?: boolean;
  autoComplete?: string;
  contextMenuHidden?: boolean;
}> = ({ style, value = '', onChangeText, placeholder, multiline, secureTextEntry }) => {
  const baseCss: React.CSSProperties = {
    width: '100%',
    boxSizing: 'border-box',
    outline: 'none',
    fontFamily: 'inherit',
    ...flattenStyle(style),
  };

  if (multiline) {
    return (
      <textarea
        style={baseCss}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChangeText?.(e.target.value)}
      />
    );
  }

  return (
    <input
      type={secureTextEntry ? 'password' : 'text'}
      style={baseCss}
      value={value}
      placeholder={placeholder}
      onChange={(e) => onChangeText?.(e.target.value)}
    />
  );
};

export const TouchableOpacity: React.FC<{
  style?: unknown;
  onPress?: () => void;
  disabled?: boolean;
  children?: React.ReactNode;
}> = ({ style, onPress, disabled, children }) => (
  <button
    type="button"
    disabled={disabled}
    onClick={() => {
      if (!disabled) onPress?.();
    }}
    style={{
      cursor: disabled ? 'not-allowed' : 'pointer',
      border: 'none',
      fontFamily: 'inherit',
      ...flattenStyle(style),
    }}
  >
    {children}
  </button>
);

export const ActivityIndicator: React.FC<{ color?: string; size?: string | number }> = ({
  color = '#fff',
}) => <span style={{ color, fontSize: 12 }}>Đang tải...</span>;

export const Alert = {
  alert(title: string, message?: string) {
    window.alert(message ? `${title}\n\n${message}` : title);
  },
};

export const Platform = {
  OS: 'web',
  select<T>(specifics: { web?: T; default?: T }): T | undefined {
    return specifics.web ?? specifics.default;
  },
};

const mockRNCNetInfo = {
  getCurrentState: () =>
    Promise.resolve({
      type: 'none',
      isConnected: false,
      isInternetReachable: false,
      details: null,
    }),
  addListener: () => {},
  removeListeners: () => {},
};

export const NativeModules: Record<string, Record<string, unknown>> = {
  RNCNetInfo: mockRNCNetInfo,
};

export const TurboModuleRegistry = {
  getEnforcing<T>(_name: string): T | null {
    return null;
  },
  get<T>(_name: string): T | null {
    return null;
  },
};

export class NativeEventEmitter {
  addListener() {
    return { remove: () => {} };
  }
  removeAllListeners() {}
}
