/**
 * Function to create the db for the libraries referred in the sbom.
 *
 * @param {Object} options Command line options
 */
export declare function prepareDB(options: Object): Promise<{
    sequelize: {
        close: () => boolean;
    };
    Namespaces: {
        tableName: any;
        store: Map<any, any>;
        init(): Promise<void>;
        findByPk(purl: any): Promise<{
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        } | null>;
        findOrCreate(options: any): Promise<(boolean | {
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        })[]>;
        findAll(options: any): Promise<{
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        }[]>;
    };
    Usages: {
        tableName: any;
        store: Map<any, any>;
        init(): Promise<void>;
        findByPk(purl: any): Promise<{
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        } | null>;
        findOrCreate(options: any): Promise<(boolean | {
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        })[]>;
        findAll(options: any): Promise<{
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        }[]>;
    };
    DataFlows: {
        tableName: any;
        store: Map<any, any>;
        init(): Promise<void>;
        findByPk(purl: any): Promise<{
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        } | null>;
        findOrCreate(options: any): Promise<(boolean | {
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        })[]>;
        findAll(options: any): Promise<{
            purl: any;
            data: any;
            createdAt: any;
            updatedAt: any;
        }[]>;
    };
} | undefined>;
export declare function catalogMavenDeps(dirPath: any, purlsJars: any, Namespaces: any, options?: {}): Promise<void>;
export declare function catalogGradleDeps(dirPath: any, purlsJars: any, Namespaces: any): Promise<void>;
export declare function createAndStoreSlice(purl: any, purlsJars: any, Usages: any, options?: {}): Promise<any>;
export declare function createSlice(purlOrLanguages: any, filePath: any, sliceType?: string, options?: {}): Promise<{
    tempDir?: undefined;
    tempDirOwned?: undefined;
    slicesFile?: undefined;
    atomFile?: undefined;
    openapiSpecFile?: undefined;
    semanticsSlicesFile?: undefined;
} | {
    tempDir: any;
    tempDirOwned: boolean;
    slicesFile: any;
    atomFile?: undefined;
    openapiSpecFile?: undefined;
    semanticsSlicesFile?: undefined;
} | {
    tempDir: any;
    tempDirOwned: boolean;
    slicesFile: any;
    atomFile: any;
    openapiSpecFile: any;
    semanticsSlicesFile: any;
}>;
export declare function purlToLanguage(purl: any, filePath: any): string | undefined;
export declare function initFromSbom(components: any, language: any): {
    purlLocationMap: {};
    purlImportsMap: {};
};
/**
 * Function to analyze the project
 *
 * @param {Object} dbObjMap DB and model instances
 * @param {Object} options Command line options
 */
export declare function analyzeProject(dbObjMap: Object, options: Object): Promise<{
    purlLocationMap: {};
    servicesMap: {};
    dataFlowFrames: {};
    userDefinedTypesMap: {};
    componentPropertiesMap?: undefined;
    metadataProperties?: undefined;
    atomFile?: undefined;
    usagesSlicesFile?: undefined;
    dataFlowSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    semanticsSlicesFile?: undefined;
    tempDir?: undefined;
    tempDirOwned?: undefined;
    cryptoComponents?: undefined;
    cryptoGeneratePurls?: undefined;
    openapiSpecFile?: undefined;
} | {
    purlLocationMap: any;
    dataFlowFrames: any;
    componentPropertiesMap: any;
    metadataProperties: any;
    cryptoComponents: any;
    cryptoGeneratePurls: any;
    servicesMap: {};
    userDefinedTypesMap: {};
    atomFile?: undefined;
    usagesSlicesFile?: undefined;
    dataFlowSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    semanticsSlicesFile?: undefined;
    tempDir?: undefined;
    tempDirOwned?: undefined;
    openapiSpecFile?: undefined;
} | {
    componentPropertiesMap?: undefined;
    metadataProperties?: undefined;
    usagesSlicesFile: any;
    dataFlowSlicesFile: any;
    semanticsSlicesFile: any;
    purlLocationMap: {};
    servicesMap: {};
    dataFlowFrames: {};
    tempDir: any;
    tempDirOwned: any;
    userDefinedTypesMap: {};
    cryptoComponents: any[];
    cryptoGeneratePurls: {};
    atomFile?: undefined;
    reachablesSlicesFile?: undefined;
    openapiSpecFile?: undefined;
} | {
    componentPropertiesMap?: undefined;
    metadataProperties?: undefined;
    atomFile: any;
    usagesSlicesFile: any;
    dataFlowSlicesFile: any;
    reachablesSlicesFile: any;
    semanticsSlicesFile: any;
    purlLocationMap: {};
    servicesMap: {};
    dataFlowFrames: {};
    tempDir: any;
    tempDirOwned: any;
    userDefinedTypesMap: {};
    cryptoComponents: any[];
    cryptoGeneratePurls: {};
    openapiSpecFile: any;
}>;
export declare function parseObjectSlices(language: any, usageSlice: any, dbObjMap: any, servicesMap?: {}, purlLocationMap?: {}, purlImportsMap?: {}, openapiSpecFile?: undefined): Promise<{}>;
/**
 * The implementation of this function is based on the logic proposed in the atom slices specification
 * https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#use
 *
 * @param {string} language Application language
 * @param {Object} userDefinedTypesMap User Defined types in the application
 * @param {Array} slice Usages array for each objectSlice
 * @param {Object} dbObjMap DB Models
 * @param {Object} purlLocationMap Object to track locations where purls are used
 * @param {Object} purlImportsMap Object to track package urls and their import aliases
 * @returns
 */
export declare function parseSliceUsages(language: string, userDefinedTypesMap: Object, slice: any[], dbObjMap: Object, purlLocationMap: Object, purlImportsMap: Object): Promise<void>;
/**
 * Method to parse semantic slice data. Currently supported for swift and scala languages.
 *
 * @param {String} language Project language.
 * @param {Array} components Components from the input SBOM
 * @param {Object} semanticsSlice Semantic slice data
 * @returns {Object} Parsed metadata
 */
export declare function parseSemanticSlices(language: string, components: any[], semanticsSlice: Object): Object;
export declare function isFilterableType(language: any, userDefinedTypesMap: any, typeFullName: any): boolean;
export declare function detectServicesFromOpenAPI(_language: any, openapiSpecFile: any, servicesMap: any): void;
/**
 * Method to detect services from annotation objects in the usage slice
 *
 * @param {string} language Application language
 * @param {Array} slice Usages array for each objectSlice
 * @param {Object} servicesMap Existing service map
 */
export declare function detectServicesFromUsages(language: string, slice: any[], servicesMap?: Object): never[] | undefined;
/**
 * Method to detect services from user defined types in the usage slice
 *
 * @param {string} language Application language
 * @param {Array} userDefinedTypes User defined types
 * @param {Object} servicesMap Existing service map
 */
export declare function detectServicesFromUDT(language: string, userDefinedTypes: any[], servicesMap: Object): void;
export declare function constructServiceName(_language: any, slice: any): string;
export declare function extractEndpoints(language: any, code: any): any;
/**
 * Method to create the SBOM with evidence file called evinse file.
 *
 * @param {Object} sliceArtefacts Various artefacts from the slice operation
 * @param {Object} options Command line options
 * @returns
 */
export declare function createEvinseFile(sliceArtefacts: Object, options: Object): any;
/**
 * Method to convert dataflow slice into usable callstack frames
 * Implemented based on the logic proposed here - https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#data-flow-slice
 *
 * @param {string} language Application language
 * @param {Object} userDefinedTypesMap User Defined types in the application
 * @param {Object} dataFlowSlice Data flow slice object from atom
 * @param {Object} dbObjMap DB models
 * @param {Object} _purlLocationMap Object to track locations where purls are used
 * @param {Object} purlImportsMap Object to track package urls and their import aliases
 */
export declare function collectDataFlowFrames(language: string, userDefinedTypesMap: Object, dataFlowSlice: Object, dbObjMap: Object, _purlLocationMap: Object, purlImportsMap: Object): Promise<{}>;
/**
 * Method to convert reachable slice into usable callstack frames and crypto components
 *
 * Implemented based on the logic proposed here - https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#data-flow-slice
 *
 * @param {string} _language Application language
 * @param {Object} reachablesSlice Reachables slice object from atom
 */
export declare function collectReachableFrames(_language: string, reachablesSlice: Object): {
    dataFlowFrames: {};
    cryptoComponents: {
        type: string;
        name: any;
        "bom-ref": any;
        description: any;
        cryptoProperties: {
            assetType: string;
            oid: any;
        };
    }[];
    cryptoGeneratePurls: {};
};
/**
 * Method to pick a callstack frame as an evidence. This method is required since CycloneDX 1.5 accepts only a single frame as evidence.
 *
 * @param {Array} dfFrames Data flow frames
 * @returns
 */
export declare function framePicker(dfFrames: any[]): any[] | undefined;
/**
 * Method to simplify types. For example, arrays ending with [] could be simplified.
 *
 * @param {string} typeFullName Full name of the type to simplify
 * @returns Simplified type string
 */
export declare function simplifyType(typeFullName: string): string;
export declare function getClassTypeFromSignature(language: any, typeFullName: any): string | undefined;
//# sourceMappingURL=evinser.d.ts.map