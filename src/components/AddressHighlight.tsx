import React from 'react';
import { StyleSheet, Text, View } from 'react-native';

interface AddressHighlightProps {
  label?: string;
  address: string;
}

/**
 * Hiển thị địa chỉ Cardano kèm tô sáng 6 ký tự đầu & 6 ký tự cuối để chống giả mạo địa chỉ (poisoning).
 */
export const AddressHighlight: React.FC<AddressHighlightProps> = ({ label, address }) => {
  const clean = address.trim();
  if (!clean) return null;

  if (clean.length <= 16) {
    return (
      <View style={styles.wrap}>
        {label ? <Text style={styles.label}>{label}</Text> : null}
        <Text style={styles.highlight} selectable>
          {clean}
        </Text>
      </View>
    );
  }

  const head = clean.slice(0, 6);
  const middle = clean.slice(6, -6);
  const tail = clean.slice(-6);

  return (
    <View style={styles.wrap}>
      {label ? <Text style={styles.label}>{label}</Text> : null}
      <View style={styles.row}>
        <Text style={styles.highlight} selectable>
          {head}
        </Text>
        <Text style={styles.middle} selectable>
          {middle}
        </Text>
        <Text style={styles.highlight} selectable>
          {tail}
        </Text>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  wrap: {
    marginTop: 4,
    gap: 2,
  },
  label: {
    fontSize: 11,
    color: '#94a3b8',
  },
  row: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
  },
  highlight: {
    fontSize: 11,
    fontWeight: '700',
    color: '#fde68a',
    backgroundColor: '#451a03',
    paddingHorizontal: 3,
    paddingVertical: 1,
    borderRadius: 4,
  },
  middle: {
    fontSize: 11,
    color: '#94a3b8',
  },
});
