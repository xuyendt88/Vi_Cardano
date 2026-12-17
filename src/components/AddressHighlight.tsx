import React from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { computeAddressVisualFingerprint } from '../security/addressVisualGuard';

interface AddressHighlightProps {
  label?: string;
  address: string;
}

/**
 * Hiển thị địa chỉ Cardano kèm tô sáng 3 điểm neo (6 đầu · 6 giữa · 6 cuối) & mã checksum #TAG4
 * để chống tấn công Address Poisoning giả mạo giống đầu/cuối.
 */
export const AddressHighlight: React.FC<AddressHighlightProps> = ({ label, address }) => {
  const fp = computeAddressVisualFingerprint(address);
  if (!fp.cleanAddress) return null;

  return (
    <View style={styles.wrap}>
      <View style={styles.labelRow}>
        {label ? <Text style={styles.label}>{label}</Text> : null}
        <Text
          style={[
            styles.tagBadge,
            {
              backgroundColor: fp.badgeBg,
              borderColor: fp.badgeBorder,
              color: fp.badgeText,
            },
          ]}
          selectable
        >
          #{fp.tag4}
        </Text>
      </View>

      {!fp.isLong ? (
        <Text style={styles.highlight} selectable>
          {fp.head}
        </Text>
      ) : (
        <View style={styles.row}>
          <Text style={styles.highlight} selectable>
            {fp.head}
          </Text>
          <Text style={styles.middle} selectable>
            {fp.beforeMid}
          </Text>
          <Text style={styles.highlightMid} selectable>
            {fp.mid}
          </Text>
          <Text style={styles.middle} selectable>
            {fp.afterMid}
          </Text>
          <Text style={styles.highlight} selectable>
            {fp.tail}
          </Text>
        </View>
      )}
    </View>
  );
};

const styles = StyleSheet.create({
  wrap: {
    marginTop: 4,
    gap: 3,
  },
  labelRow: {
    flexDirection: 'row',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: 6,
  },
  label: {
    fontSize: 11,
    color: '#94a3b8',
  },
  tagBadge: {
    fontSize: 10,
    fontWeight: '800',
    paddingHorizontal: 6,
    paddingVertical: 1,
    borderRadius: 999,
    borderWidth: 1,
    fontFamily: 'monospace',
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
  highlightMid: {
    fontSize: 11,
    fontWeight: '700',
    color: '#bae6fd',
    backgroundColor: '#0c4a6e',
    paddingHorizontal: 3,
    paddingVertical: 1,
    borderRadius: 4,
  },
  middle: {
    fontSize: 11,
    color: '#94a3b8',
  },
});
