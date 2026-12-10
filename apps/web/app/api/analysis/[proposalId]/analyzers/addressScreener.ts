import { getJsonRpcClient } from "@/utils/viem";
import { ethers } from "ethers";
import detectProxy from "evm-proxy-detection";
import { http, createPublicClient } from "viem";
import { mainnet } from "viem/chains";
import chainalysisScreenerAbi from "./abis/sanctions.json";
import { hopBlocklist } from "./scams/blocklist";
import cryptoScams from "./scams/evm.json";

import {
  type Address,
  type GetAddressSecurityOverviewResponse,
  type GetNftSecurityResponse,
  type ScamProfile,
  ScamType,
  type Warning,
} from "@/utils/providers/tally/types";
import type { EIP1193ProviderRequestFunc } from "evm-proxy-detection/build/cjs/types";
import { detectMetamorphism } from "./metamorphic-detection";
// import {
//   checkAddressForScam,
//   checkAddressForWarning,
//   checkAddressesForScams,
// } from "./riskAnalyzer";

const ETHERSCAN_API_KEY = process.env.ETHERSCAN_API_KEY;
if (!ETHERSCAN_API_KEY) {
  throw new Error("ETHERSCAN_API_KEY is required.");
}

export async function checkTransactionHistory(
  address: Address,
): Promise<boolean> {
  const rpc = `https://eth-mainnet.g.alchemy.com/v2/${process.env.ALCHEMY_API_KEY}`;
  const provider = new ethers.JsonRpcProvider(rpc);
  const txCount = await provider.getTransactionCount(address);
  return txCount > 5;
}

async function isContract(address: Address): Promise<boolean> {
  const rpc = `https://eth-mainnet.g.alchemy.com/v2/${process.env.ALCHEMY_API_KEY}`;
  const provider = new ethers.JsonRpcProvider(rpc);
  const code = await provider.getCode(address);
  return code !== "0x";
}

async function isContractVerified(address: Address): Promise<boolean> {
  try {
    const apiUrl = `https://api.etherscan.io/api?action=getsourcecode&address=${address}&apikey=${ETHERSCAN_API_KEY}&module=contract`;
    const response = await fetch(apiUrl);
    const data = await response.json();

    if (data.status === "0") {
      throw new Error(`Error occurred: ${data?.result}`);
    }
    if (data.status === "1" && data.result.length > 0) {
      const contractInfo = data.result[0];
      console.log({ contractInfo });
      if (contractInfo.ABI !== "Contract source code not verified") {
        return true; // Contract is verified
      }
    }
  } catch (error) {
    console.error("Error:", error);
  }
  return false; // Not a verified contract
}

async function supportsInterface(
  address: Address,
  interfaceId: string,
): Promise<boolean> {
  const rpc = `https://eth-mainnet.g.alchemy.com/v2/${process.env.ALCHEMY_API_KEY}`;
  const provider = new ethers.JsonRpcProvider(rpc);
  const abi = [
    {
      inputs: [{ internalType: "bytes4", name: "interfaceId", type: "bytes4" }],
      name: "supportsInterface",
      outputs: [{ internalType: "bool", name: "", type: "bool" }],
      stateMutability: "view",
      type: "function",
    },
  ];
  const contract = new ethers.Contract(address, abi, provider);

  try {
    const isSupported = await contract.supportsInterface(interfaceId);
    return isSupported;
  } catch (error) {
    console.error("Error checking interface support:", error);
    return false;
  }
}

async function isNft(address: Address): Promise<boolean> {
  const isErc721 = await supportsInterface(address, "0x80ac58cd");
  const isErc1155 = await supportsInterface(address, "0xd9b67a26");
  return isErc721 || isErc1155;
}

export const getAddressSecurityOverview = async (address: Address) => {
  const res = await fetch(
    `https://api.gopluslabs.io/api/v1/address_security/${address}`,
  );
  const { code, result } =
    (await res.json()) as GetAddressSecurityOverviewResponse;
  if (code !== 1 || !result) {
    return {
      cyberCrime: false,
      moneyLaundering: false,
      financialCrime: false,
      darkwebTransactions: false,
      phishingActivities: false,
      fakeKyc: false,
      blacklist: false,
      stealingAttack: false,
      blackmailActivities: false,
      sanctioned: false,
      maliciousMiningActivities: false,
      honeypot: false,
    };
  }

  const insights = {
    cyberCrime: !!Number(result.cybercrime),
    moneyLaundering: !!Number(result.money_laundering),
    financialCrime: !!Number(result.financial_crime),
    darkwebTransactions: !!Number(result.darkweb_transactions),
    phishingActivities: !!Number(result.phishing_activities),
    fakeKyc: !!Number(result.fake_kyc),
    blacklist: !!Number(result.blacklist_doubt),
    stealingAttack: !!Number(result.stealing_attack),
    blackmailActivities: !!Number(result.blackmail_activities),
    sanctioned: !!Number(result.sanctioned),
    maliciousMiningActivities: !!Number(result.malicious_mining_activities),
    honeypot: !!Number(result.honeypot_related_address),
  };

  return insights;
};

export const getNftSecurityOverview = async (address: Address) => {
  const res = await fetch(
    `https://api.gopluslabs.io/api/v1/nft_security/${address}`,
  );
  const { code, result } = (await res.json()) as GetNftSecurityResponse;
  if (code !== 1 || !result) return;

  const insights = {
    averagePrice24h: result.average_price_24h,
    createBlockNumber: result.create_block_number,
    creatorAddress: result.creator_address,
    discordUrl: result.discord_url,
    githubUrl: result.github_url,
    highestPrice: result.highest_price,
    lowestPrice24h: result.lowest_price_24h,
    maliciousNftContract: Boolean(result.malicious_nft_contract),
    mediumUrl: result.medium_url,
    metadataFrozen: Boolean(result.metadata_frozen),
    nftDescription: result.nft_description,
    nftErc: result.nft_erc,
    nftItems: result.nft_items,
    nftName: result.nft_name,
    nftOpenSource: Boolean(result.nft_open_source),
    nftOwnerNumber: result.nft_owner_number,
    nftProxy: Boolean(result.nft_proxy),
    nftSymbol: result.nft_symbol,
    nftVerified: Boolean(result.nft_verified),
    oversupplyMinting: Boolean(result.oversupply_minting),
    privilegedBurn: result.privileged_burn,
    privilegedMinting: result.privileged_minting,
    redCheckMark: Boolean(result.red_check_mark),
    restrictedApproval: Boolean(result.restricted_approval),
    sales24h: result.sales_24h,
    sameNfts: result.same_nfts,
    selfDestruct: result.self_destruct,
    telegramUrl: result.telegram_url,
    tokenId: result.token_id,
    tokenOwner: result.token_owner,
    totalVolume: result.total_volume,
    tradedVolume24h: result.traded_volume_24h,
    transferWithoutApproval: result.transfer_without_approval,
    trustList: Boolean(result.trust_list),
    twitterUrl: result.twitter_url,
    websiteUrl: result.website_url,
  };

  let creatorScamProfile = undefined;
  if (insights.creatorAddress) {
    creatorScamProfile = (
      await checkAddressesForScams(
        [insights.creatorAddress],
        ScamType.Token_Creator,
      )
    )?.[0];
  }

  const requiredInsights = {
    creator: creatorScamProfile,
    maliciousNftContract: Boolean(insights.maliciousNftContract),
    nftOpenSource: Boolean(insights.nftOpenSource),
    nftProxy: Boolean(insights.nftProxy),
    nftVerified: Boolean(insights.nftVerified),
    selfDestruct: insights.selfDestruct?.value > 0,
  };
  return requiredInsights;
};

// Legacy Chainalysis sanctions oracle on Ethereum mainnet (stopped updating March 2026).
const CHAINALYSIS_ORACLE_CONTRACT_ADDRESS =
  "0x40C57923924B5c5c5455c48D93317139ADDaC8fb" as const;

async function isSanctionedViaApi(
  address: Address,
  rawApiUrl: string,
): Promise<boolean> {
  let base: URL;
  try {
    base = new URL(rawApiUrl.trim());
  } catch {
    throw new Error("SANCTIONS_API_URL must be a valid https:// URL");
  }
  if (base.protocol !== "https:" || base.username || base.password) {
    throw new Error(
      "SANCTIONS_API_URL must use an https:// origin without credentials",
    );
  }
  const basePath = base.pathname.replace(/\/+$/, "");
  const endpoint = new URL(base.origin);
  endpoint.pathname = `${basePath}/v1/check/${encodeURIComponent(address)}`;
  endpoint.searchParams.set("only", "sanctions");

  const headers: Record<string, string> = { Accept: "application/json" };
  const apiKey = process.env.SANCTIONS_API_KEY?.trim();
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(endpoint.toString(), {
      headers,
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`Sanctions API returned HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      sanctions?: { complete?: unknown; status?: unknown };
    };
    if (data?.sanctions?.complete !== true) {
      throw new Error("Sanctions API response was incomplete");
    }
    if (data.sanctions.status === "SANCTIONED") return true;
    if (
      data.sanctions.status === "NONE" ||
      data.sanctions.status === "UNSANCTIONED"
    ) {
      return false;
    }
    throw new Error("Sanctions API returned an unrecognized status");
  } finally {
    clearTimeout(timer);
  }
}

async function isSanctionedByChainalysis(address: Address): Promise<boolean> {
  const apiUrl = process.env.SANCTIONS_API_URL?.trim();
  if (apiUrl) {
    return isSanctionedViaApi(address, apiUrl);
  }

  const client = createPublicClient({
    chain: mainnet,
    transport: http(),
  });
  const oracleAddress = (process.env.SANCTIONS_ORACLE_ADDRESS?.trim() ||
    CHAINALYSIS_ORACLE_CONTRACT_ADDRESS) as `0x${string}`;

  const isSanctioned = await client.readContract({
    address: oracleAddress,
    abi: chainalysisScreenerAbi,
    functionName: "isSanctioned",
    args: [address],
  });

  return isSanctioned as boolean;
}

export async function checkAddressesForScams(
  addresses: string[],
  type: keyof typeof ScamType,
) {
  const scamProfiles: ScamProfile[] = [];
  for (const address of addresses) {
    const scamProfile = await checkAddressForScam(address as Address);
    scamProfiles.push({
      address: address as Address,
      type,
      ...scamProfile,
    });
  }

  return scamProfiles;
}

export async function checkAddressesForWarnings(addresses: Address[]) {
  const warnings: Warning[] = [];
  for (const address of addresses) {
    const warning = await checkAddressForWarning(address);
    console.log({ warning });
    const warningUpdated: Warning = { address, ...warning };
    warnings.push(warningUpdated);
  }

  return warnings;
}

export function hasMentionedInScams(address: Address) {
  return cryptoScams.some((scam) => scam.WAddress === address);
}

async function checkAddressForWarning(address: Address) {
  const isContractAddress = await isContract(address);
  let isVerified = false;
  let isProxy = false;
  let isNftContract = false;
  let nftRiskAnalysis = undefined;
  let metamorphicAnalysis = undefined;
  if (isContractAddress) {
    isVerified = await isContractVerified(address);

    if (!isVerified) {
      console.warn(`Contract at address ${address} is not verified.`);
    }

    isNftContract = (await isNft(address)) ?? false;

    if (isNftContract) {
      console.log(`Contract at address ${address} is an NFT contract.`);
      nftRiskAnalysis = await getNftSecurityOverview(address);
    }

    if (address?.startsWith("0x")) {
      const jsonRpcClient = getJsonRpcClient();

      const result = await detectProxy(
        address as Address,
        jsonRpcClient.request as EIP1193ProviderRequestFunc,
      );

      if (result) {
        console.warn(`Proxy detected for address ${address}`);
        isProxy = true;
      }
    }

    metamorphicAnalysis = await detectMetamorphism(address);
  }

  return {
    isContract: isContractAddress,
    isVerified,
    isProxy,
    isNftContract,
    nftRiskAnalysis,
    metamorphicAnalysis,
  };
}

async function checkAddressForScam(address: Address) {
  console.log(`Checking address ${address} for scams...`);

  const isSanctioned = await isSanctionedByChainalysis(address);
  const isScam = hasMentionedInScams(address);
  const isUnderHopProtocolBlocklist = hopBlocklist.includes(address);
  const addressSecurityOverview = await getAddressSecurityOverview(address);

  return {
    isSanctioned,
    isScam,
    isUnderHopProtocolBlocklist,
    addressSecurityOverview,
  };
}
